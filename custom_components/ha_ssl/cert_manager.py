"""Issuance / renewal orchestration for the ACME certificate integration."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import pathlib
import re
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .acme_client import AcmeClient, AcmeError, load_or_create_account_key
from .const import (
    ACCOUNT_KEY_DIR,
    ACCOUNT_KEY_FILE,
    ACME_DIRECTORY_PRODUCTION,
    ACME_DIRECTORY_STAGING,
    BACKUP_FILE_PREFIX,
    CERT_FILE_NAME,
    CONF_CERT_DIR,
    CONF_CERT_DOMAINS,
    CONF_DOMAIN,
    CONF_PROVIDER,
    CONF_STAGING,
    DEFAULT_CERT_DIR,
    DEFAULT_WAIT_TIMEOUT,
    DOH_RESOLVERS,
    FALLBACK_CERT_DIR,
    KEY_FILE_NAME,
    PURGE_MARKER_FILE,
    STATE_FILE,
)
from .doh import DohResolver
from .providers import DnsProviderError, async_create_provider

_LOGGER = logging.getLogger(__name__)


class CertIssueError(Exception):
    """Raised when a certificate cannot be issued."""


@dataclass
class CertInfo:
    """Parsed information about the certificate on disk."""

    exists: bool = False
    path: str = ""
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    san: tuple[str, ...] = ()
    chain_length: int = 0
    last_error: str | None = None
    last_issued_at: datetime | None = None

    @property
    def days_left(self) -> int | None:
        """Days until expiry, negative when already expired."""
        if self.valid_to is None:
            return None
        return (self.valid_to - datetime.now(timezone.utc)).days


def _parse_cert_time(cert: x509.Certificate, attr: str) -> datetime:
    """Read a certificate timestamp in a timezone aware form."""
    utc_attr = f"{attr}_utc"
    value = getattr(cert, utc_attr, None)
    if value is not None:
        return value
    legacy = getattr(cert, attr).replace(tzinfo=timezone.utc)
    return legacy


class CertManager:
    """Issue and renew certificates for a single config entry."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        """Initialize the manager."""
        self.hass = hass
        self.entry = entry
        self._lock = asyncio.Lock()
        self._writable_cert_dir: str | None = None
        self.last_error: str | None = None
        self.last_issued_at: datetime | None = None

    def _create_acme_session(self) -> tuple[aiohttp.ClientSession, DohResolver]:
        """Fresh session per issuance: resolve through DoH, IPv4 only."""
        doh = DohResolver()
        session = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(
                resolver=doh,
                ttl_dns_cache=600,
                force_close=True,
                enable_cleanup_closed=True,
            )
        )
        return session, doh

    async def async_close(self) -> None:
        """Nothing to release: sessions are owned by each issuance."""

    @property
    def domain(self) -> str:
        """Configured DNS name."""
        return str(self.entry.data[CONF_DOMAIN])

    async def provider_lookup(self) -> tuple[str, str]:
        """Find (zone, relative) for the primary domain through the provider API."""
        provider = async_create_provider(
            async_get_clientsession(self.hass),
            str(self.entry.data.get(CONF_PROVIDER) or ""),
            dict(self.entry.data),
        )
        return await provider.async_find_zone(self.domain)

    @property
    def domains(self) -> list[str]:
        """Every DNS name this certificate must cover."""
        raw = str(self.entry.options.get(CONF_CERT_DOMAINS) or "").strip()
        if not raw:
            return [self.domain]
        names = [
            item.strip().lower().rstrip(".")
            for item in raw.replace("，", ",").split(",")
            if item.strip()
        ]
        return names or [self.domain]

    @property
    def cert_dir(self) -> str:
        """Directory holding the certificate files.

        Pure in-memory lookup: the real directory is resolved once at setup with
        :meth:`resolve_cert_dir`, so no filesystem call happens on the event
        loop when this is read from async code.
        """
        if self._writable_cert_dir is not None:
            return self._writable_cert_dir
        return str(self.entry.data.get(CONF_CERT_DIR) or DEFAULT_CERT_DIR)

    def resolve_cert_dir(self) -> str:
        """Resolve and cache the certificate directory (blocking, use executor)."""
        if self._writable_cert_dir is not None:
            return self._writable_cert_dir
        configured = str(self.entry.data.get(CONF_CERT_DIR) or DEFAULT_CERT_DIR)
        resolved = configured
        if configured != FALLBACK_CERT_DIR:
            configured_file = pathlib.Path(configured) / CERT_FILE_NAME
            fallback_file = pathlib.Path(FALLBACK_CERT_DIR) / CERT_FILE_NAME
            if not configured_file.exists() and fallback_file.exists():
                resolved = FALLBACK_CERT_DIR
        self._writable_cert_dir = resolved
        return resolved

    @property
    def fullchain_path(self) -> str:
        """Full chain file path."""
        return os.path.join(self.cert_dir, CERT_FILE_NAME)

    @property
    def key_path(self) -> str:
        """Private key file path."""
        return os.path.join(self.cert_dir, KEY_FILE_NAME)

    @property
    def busy(self) -> bool | None:
        """Whether a job is already running."""
        return self._lock.locked()

    # ---------------------------------------------------------------- reading

    def read_cert(self) -> CertInfo:
        """Parse the certificate currently on disk (blocking, use executor)."""
        path = self.fullchain_path
        info = CertInfo(exists=False, path=path)
        if not os.path.exists(path):
            info.last_error = self.last_error
            return info

        try:
            raw = pathlib.Path(path).read_text(encoding="utf-8")
            first_block = raw.split("-----END CERTIFICATE-----")[0]
            pem = first_block + "-----END CERTIFICATE-----\n"
            cert = x509.load_pem_x509_certificate(pem.encode())
        except (OSError, ValueError) as err:
            info.last_error = f"读取证书失败：{err}"
            return info

        common_name = ""
        for attribute in cert.subject.get_attributes_for_oid(
            x509.oid.NameOID.COMMON_NAME
        ):
            common_name = attribute.value
            break

        issuer_cn = ""
        for attribute in cert.issuer.get_attributes_for_oid(
            x509.oid.NameOID.COMMON_NAME
        ):
            issuer_cn = attribute.value
            break

        info.exists = True
        info.subject = common_name
        info.issuer = issuer_cn
        info.serial = format(cert.serial_number, "x")
        info.valid_from = _parse_cert_time(cert, "not_valid_before")
        info.valid_to = _parse_cert_time(cert, "not_valid_after")
        try:
            info.san = tuple(
                str(name)
                for name in cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value.get_values_for_type(x509.DNSName)
            )
        except x509.ExtensionNotFound:
            info.san = ()
        info.chain_length = len(
            [
                block
                for block in raw.split("-----BEGIN CERTIFICATE-----")
                if block.strip()
            ]
        )
        info.last_error = self.last_error
        info.last_issued_at = self.last_issued_at
        return info

    def read_cert_state(self) -> tuple[CertInfo, bool]:
        """Read the certificate and the purge marker in one executor job.

        Both touches the filesystem, so async callers must hand this to
        ``hass.async_add_executor_job`` instead of checking the marker inline.
        """
        purged = (pathlib.Path(ACCOUNT_KEY_DIR) / PURGE_MARKER_FILE).exists()
        return self.read_cert(), purged

    # --------------------------------------------------------------- issuing

    async def async_issue(self) -> CertInfo:
        """Issue with its own short-lived ACME session.

        The session must not be reused across reloads: unloading an entry
        closes it, and an issuance still running would then fail with
        "Session is closed".
        """
        session, doh = self._create_acme_session()
        try:
            return await self._async_issue_inner(session)
        finally:
            await session.close()
            await doh.close()

    async def _async_issue_inner(self, acme_session: aiohttp.ClientSession) -> CertInfo:
        """Run a full dns-01 issuance and write the files."""
        if self._lock.locked():
            raise CertIssueError("已有一签发任务在运行，请稍后再试")

        async with self._lock:
            cooldown = await self.hass.async_add_executor_job(read_retry_after)
            if cooldown and cooldown > datetime.now(timezone.utc):
                local = cooldown.astimezone().strftime("%Y-%m-%d %H:%M")
                raise CertIssueError(
                    "Let's Encrypt 限流退避中：最早 "
                    f"{local} 之后才能再签。当前证书仍在有效期内，"
                    "不必重复签发；到时间后自动续期或手动签发即可。"
                )
            domains = self.domains
            provider_key = str(self.entry.data.get(CONF_PROVIDER) or "")
            directory = (
                ACME_DIRECTORY_STAGING
                if self.entry.data.get(CONF_STAGING)
                else ACME_DIRECTORY_PRODUCTION
            )

            await self.hass.async_add_executor_job(self._ensure_dirs)

            session = async_get_clientsession(self.hass)
            account_key_path = os.path.join(ACCOUNT_KEY_DIR, ACCOUNT_KEY_FILE)
            account_key = await self.hass.async_add_executor_job(
                load_or_create_account_key, account_key_path
            )

            client = AcmeClient(acme_session, directory, account_key)
            provider = async_create_provider(session, provider_key, dict(self.entry.data))

            try:
                await client.async_initialize()
            except (AcmeError, DnsProviderError) as err:
                self.last_error = str(err)
                raise CertIssueError(str(err)) from err
            except Exception as err:  # noqa: BLE001
                _LOGGER.exception("初始化 ACME 或定位域名失败")
                self.last_error = f"{type(err).__name__}: {err}"
                raise CertIssueError(self.last_error) from err

            handles: list[str] = []
            challenges: dict[str, tuple[str, str]] = {}

            async def prepare_txt(identifier: str, value: str) -> None:
                """Create the challenge record for one name and wait for it."""
                base = identifier.lower().lstrip("*.").rstrip(".")
                if base not in challenges:
                    zone, relative = await provider.async_find_zone(base)
                    rr = "_acme-challenge"
                    if relative:
                        rr = f"{rr}.{relative}"
                    challenges[base] = (zone, rr)
                zone, rr = challenges[base]
                await provider.async_clean_stale(zone, rr)
                handles.append(await provider.async_add_txt(zone, rr, value))
                await self._async_wait_txt(f"{rr}.{zone}", value)

            async def cleanup_txt() -> None:
                """Remove every challenge record this run created."""
                while handles:
                    current = handles.pop()
                    try:
                        await provider.async_delete_txt(current)
                    except DnsProviderError as err:
                        _LOGGER.warning("删除 TXT 记录失败：%s", err)

            try:
                cert_pem, key_pem = await client.async_issue(
                    domains, prepare_txt, cleanup_txt, DEFAULT_WAIT_TIMEOUT
                )
            except (
                AcmeError,
                DnsProviderError,
                CertIssueError,
                aiohttp.ClientError,
                asyncio.TimeoutError,
            ) as err:
                _LOGGER.exception("签发请求失败")
                if "retry after" in str(err).lower() and "too many" in str(err).lower():
                    match = re.search(
                        r"retry after (\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}) UTC",
                        str(err),
                    )
                    if match:
                        try:
                            stamp = datetime.fromisoformat(
                                f"{match.group(1)}T{match.group(2)}"
                            ).replace(tzinfo=timezone.utc)
                            await self.hass.async_add_executor_job(
                                save_retry_after, stamp
                            )
                        except ValueError:
                            _LOGGER.warning("无法解析 ACME 限流时间：%s", match.group(0))
                message = _friendly_issue_error(err)
                self.last_error = message
                raise CertIssueError(message) from err
            finally:
                await cleanup_txt()

            await self.hass.async_add_executor_job(clear_retry_after)
            await self.hass.async_add_executor_job(
                self._write_files, cert_pem, key_pem
            )
            self.last_error = None
            self.last_issued_at = datetime.now(timezone.utc)
            _LOGGER.info(
                "证书签发成功：%s（写入 %s）", "、".join(domains), self.cert_dir
            )
            return await self.hass.async_add_executor_job(self.read_cert)

    def _ensure_dirs(self) -> None:
        configured = str(self.entry.data.get(CONF_CERT_DIR) or DEFAULT_CERT_DIR)
        candidates = [configured]
        if configured != FALLBACK_CERT_DIR:
            candidates.append(FALLBACK_CERT_DIR)

        for candidate in candidates:
            try:
                path = pathlib.Path(candidate)
                path.mkdir(parents=True, exist_ok=True)
                probe = path / ".ha_ssl_write_test"
                probe.write_text("ok", encoding="utf-8")
                probe.unlink()
            except OSError as err:
                _LOGGER.warning("证书目录 %s 不可写（%s），尝试下一个", candidate, err)
                continue
            if candidate != configured:
                _LOGGER.warning(
                    "配置的证书目录 %s 不可写，改用 %s；请同步更新 HTTPS 配置里的路径",
                    configured,
                    candidate,
                )
            self._writable_cert_dir = candidate
            pathlib.Path(ACCOUNT_KEY_DIR).mkdir(parents=True, exist_ok=True)
            return

        raise CertIssueError(f"没有可写的证书目录：{', '.join(candidates)}")

    def _write_files(self, cert_pem: str, key_pem: bytes) -> None:
        chain_path = pathlib.Path(self.fullchain_path)
        chain_path.write_text(cert_pem.strip() + "\n", encoding="utf-8")
        key_path = pathlib.Path(self.key_path)
        key_path.write_bytes(key_pem)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            _LOGGER.debug("无法设置私钥权限：%s", key_path)

        state_path = pathlib.Path(ACCOUNT_KEY_DIR) / STATE_FILE
        state_path.write_text(
            json.dumps(
                {
                    "domain": self.domain,
                    "issued_at": datetime.now(timezone.utc).isoformat(),
                    "cert_dir": self.cert_dir,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    # ------------------------------------------------------ dns propagation

    async def _async_lookup_txt(self, fqdn: str, value: str) -> bool:
        """Check the TXT record through public DNS-over-HTTPS resolvers."""
        session = async_get_clientsession(self.hass)
        params = {"name": fqdn, "type": "TXT"}
        headers = {"Accept": "application/dns-json"}
        timeout = aiohttp.ClientTimeout(total=10)

        for resolver in DOH_RESOLVERS:
            try:
                async with session.get(
                    resolver, params=params, headers=headers, timeout=timeout
                ) as resp:
                    if resp.status != 200:
                        continue
                    payload = await resp.json(content_type=None)
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
                continue

            for answer in payload.get("Answer") or []:
                if int(answer.get("type", 0)) != 16:
                    continue
                data = str(answer.get("data", "")).strip('"')
                if data == value:
                    return True
        return False

    async def _async_wait_txt(
        self, fqdn: str, value: str, timeout: int = DEFAULT_WAIT_TIMEOUT
    ) -> None:
        """Block until the challenge TXT record is visible through DoH."""
        started = time.monotonic()
        while not await self._async_lookup_txt(fqdn, value):
            if time.monotonic() - started > timeout:
                raise CertIssueError(
                    f"等待 {fqdn} 的 TXT 记录生效超时（{timeout}s）"
                )
            await asyncio.sleep(5)


# --------------------------------------------------------------- http config



def _validate_cert_pair(fullchain: str, key: str) -> None:
    """Load the certificate and key once so a bad pair never reaches a restart."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(fullchain, key)
    except (OSError, ssl.SSLError) as err:
        raise ValueError(f"证书或私钥无法加载：{err}") from err


HTTPS_BOOTSTRAP_FILE = "https_bootstrap.json"

# Endpoint that answers without authentication. Probing an authenticated
# endpoint (e.g. /api/) returns 401 and makes HA record a failed login attempt
# from 127.0.0.1, which ends up as a persistent notification on every restart.
_TLS_PROBE_PATH = "/auth/providers"


def _cert_fingerprint(fullchain: str) -> str:
    """Return a stable fingerprint of the certificate file."""
    import hashlib

    data = pathlib.Path(fullchain).read_bytes()
    return hashlib.sha256(data).hexdigest()


async def async_local_tls_ready(
    hass: HomeAssistant, port: int | None = 8123
) -> bool:
    """Return True when 127.0.0.1:<port> answers over TLS."""
    session = async_get_clientsession(hass)
    try:
        async with session.get(
            f"https://127.0.0.1:{_coerce_port(port)}{_TLS_PROBE_PATH}",
            ssl=False,
            timeout=aiohttp.ClientTimeout(total=8),
        ) as resp:
            await resp.read()
            # Any HTTP answer (200/400/404) proves TLS is up; /api/ needed no
            # token and got 401, which HA logged as a failed login from 127.0.0.1.
            return resp.status < 500
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return False


async def async_http_active_port(hass: HomeAssistant, default: int = 8123) -> int:
    """Return the port HA's HTTP server will use on this start."""
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        return default
    store = await async_get_and_load_store(hass)
    cfg = store.pending or store.stable or {}
    return _coerce_port(cfg.get("server_port"), default)


async def async_config_uses_cert(hass: HomeAssistant, fullchain: str) -> bool:
    """Return True when stable or pending HTTP config points at our certificate."""
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        return False
    store = await async_get_and_load_store(hass)
    for slot in (store.stable, store.pending):
        if slot and slot.get("ssl_certificate") == fullchain:
            return True
    return False


def _coerce_port(port: Any, default: int = 8123) -> int:
    """Return a clean integer port (options flow may hand us 8123.0)."""
    try:
        value = int(float(port))
    except (TypeError, ValueError):
        return default
    return value if 0 < value < 65536 else default


async def async_sync_external_url(
    hass: HomeAssistant, domain: str, port: int | None = None
) -> str | None:
    """Point the advertised external URL at the certificate domain over https."""
    from urllib.parse import urlparse  # noqa: PLC0415

    external = hass.config.external_url
    target_port = _coerce_port(port)
    if not external:
        new_url = f"https://{domain.lower()}:{target_port}"
        try:
            await hass.config.async_update(external_url=new_url)
        except Exception:  # noqa: BLE001
            _LOGGER.exception("写入 external_url 失败")
            return None
        return f"external_url 原为空，已自动设为 {new_url}"
    parsed = urlparse(external)
    target_port = _coerce_port(port or _safe_port(parsed))
    if parsed.scheme == "https" and parsed.hostname == domain.lower() and _safe_port(parsed) == target_port:
        return None
    new_url = parsed._replace(
        scheme="https", netloc=f"{domain.lower()}:{target_port}"
    ).geturl()
    try:
        await hass.config.async_update(external_url=new_url)
    except Exception:  # noqa: BLE001
        _LOGGER.exception("更新 external_url 失败")
        return None
    return f"external_url 已切换为 {new_url}"


def _safe_port(parsed: Any) -> int | None:
    """urlparse().port raises on malformed values such as ``8123.0``."""
    try:
        return parsed.port
    except ValueError:
        return None


RETRY_AFTER_FILE = "retry_after.json"


def _retry_after_path() -> pathlib.Path:
    return pathlib.Path(ACCOUNT_KEY_DIR) / RETRY_AFTER_FILE


def read_retry_after() -> datetime | None:
    """Return the persisted ACME retry-after timestamp, if still in the future."""
    path = _retry_after_path()
    if not path.exists():
        return None
    try:
        stamp = json.loads(path.read_text(encoding="utf-8")).get("retry_after")
        value = datetime.fromisoformat(stamp)
    except (OSError, ValueError, TypeError):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def save_retry_after(value: datetime) -> None:
    """Persist a cooldown so a restart will not hit the ACME limit again."""
    path = _retry_after_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"retry_after": value.astimezone(timezone.utc).isoformat()}),
            encoding="utf-8",
        )
    except OSError:
        _LOGGER.exception("写入限流退避时间失败")


def clear_retry_after() -> None:
    """Remove the cooldown after a successful issuance."""
    try:
        _retry_after_path().unlink(missing_ok=True)
    except OSError:
        _LOGGER.exception("清除限流退避时间失败")


def _friendly_issue_error(err: Exception) -> str:
    """Turn ACME errors into actionable Chinese text."""
    raw = str(err)
    lowered = raw.lower()
    if "too many certificates" in lowered or "ratelimited" in lowered:
        retry = ""
        match = re.search(r"retry after (\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}) UTC", raw)
        if match:
            from datetime import datetime, timedelta  # noqa: PLC0415

            try:
                utc = datetime.fromisoformat(f"{match.group(1)}T{match.group(2)}")
                local = utc + timedelta(hours=8)
                retry = f"，最早 {local:%Y-%m-%d %H:%M}（北京时间）后可再签"
            except ValueError:
                retry = f"，最早 {match.group(1)} {match.group(2)} UTC 后可再签"
        return (
            "Let's Encrypt 限流：同一组域名 168 小时内最多签发 5 张证书"
            f"{retry}。当前证书仍在有效期内，不需要重复签发；"
            "等窗口过去后再点「立即签发」，或等自动续期。"
        )
    return f"{type(err).__name__}: {raw}" if raw else type(err).__name__


def purge_certificate_files(
    fullchain: str,
    key: str,
    account_key: str,
    backup_dir: str,
    remove_backups: bool = True,
) -> dict[str, Any]:
    """Delete the certificate, account key and (optionally) backups."""
    removed: list[str] = []
    failed: list[dict[str, str]] = []
    targets = [fullchain, key, account_key]
    if remove_backups:
        try:
            pattern = f"{BACKUP_FILE_PREFIX}*.zip"
            targets.extend(str(p) for p in pathlib.Path(backup_dir).glob(pattern))
        except OSError as err:
            failed.append({"path": backup_dir, "error": str(err)})
    for target in targets:
        try:
            if target and pathlib.Path(target).exists():
                pathlib.Path(target).unlink()
                removed.append(target)
        except OSError as err:
            failed.append({"path": target, "error": str(err)})
    try:
        marker = pathlib.Path(ACCOUNT_KEY_DIR) / PURGE_MARKER_FILE
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(str(int(time.time())), encoding="utf-8")
    except OSError as err:
        failed.append({"path": "purge-marker", "error": str(err)})
    return {"removed": removed, "failed": failed}


def clear_purge_marker() -> bool:
    """Drop the purge marker so a re-configured instance can issue again."""
    marker = pathlib.Path(ACCOUNT_KEY_DIR) / PURGE_MARKER_FILE
    try:
        if marker.exists():
            marker.unlink()
            return True
    except OSError:
        _LOGGER.exception("清除 purge 标记失败")
    return False


async def async_clear_https_config(
    hass: HomeAssistant, fullchain: str, key: str
) -> dict[str, Any]:
    """Remove our certificate from HA's HTTP config (used by the purge service).

    Only the two SSL keys are dropped, the rest of the HTTP config (port,
    profile, ...) is preserved. Returns ``needs_restart`` so the caller can
    decide whether to restart.
    """
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        await async_notify_manual_yaml(hass, fullchain, key, remove=True)
        return {
            "mode": "manual",
            "changed": False,
            "message": (
                "当前 Home Assistant 版本需要手动把 configuration.yaml 里的 "
                "ssl_certificate / ssl_key 两行删掉，已发出通知"
            ),
            "needs_restart": False,
        }

    store = await async_get_and_load_store(hass)
    stable = store.stable or {}
    pending = store.pending
    ours = bool(
        stable.get("ssl_certificate") == fullchain or stable.get("ssl_key") == key
    )

    if not ours and not (pending and pending.get("ssl_certificate") == fullchain):
        return {
            "mode": "storage",
            "changed": False,
            "message": "HTTP 配置里没有本集成的证书，无需清理",
            "needs_restart": False,
        }

    config = dict(stable)
    config.pop("ssl_certificate", None)
    config.pop("ssl_key", None)
    await store.async_set_pending(config)
    return {
        "mode": "storage",
        "changed": True,
        "message": "已从 HTTP 配置里移除证书与私钥（其余设置保留），重启后生效",
        "needs_restart": True,
    }


async def async_restore_default_port(
    hass: HomeAssistant, current_port: Any, default: int = 8123
) -> dict[str, Any]:
    """Put the HTTP server port back to the default when the entry is removed."""
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        return {"changed": False, "message": "旧版 YAML 配置，未自动改端口"}

    store = await async_get_and_load_store(hass)
    active = store.pending or store.stable or {}
    stored = _coerce_port(active.get("server_port"))
    wanted = _coerce_port(current_port)
    if stored == default or stored != wanted:
        return {
            "changed": False,
            "message": f"HTTP 端口是 {stored}，无需恢复默认",
        }
    config = dict(active)
    config["server_port"] = default
    await store.async_set_pending(config)
    return {
        "changed": True,
        "message": f"HTTP 端口 {stored} 已改回默认 {default}，下次重启生效",
        "needs_restart": True,
    }


async def async_pending_uses_cert(hass: HomeAssistant, fullchain: str) -> bool:
    """Return True when the pending HTTP config points at our certificate."""
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        return False
    store = await async_get_and_load_store(hass)
    pending = store.pending
    return bool(pending and pending.get("ssl_certificate") == fullchain)


async def async_maybe_promote_https(
    hass: HomeAssistant, fullchain: str, port: int | None = 8123
) -> str | None:
    """Promote our pending HTTP config once TLS is verified locally."""
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        return None

    store = await async_get_and_load_store(hass)
    pending = store.pending
    if not pending or pending.get("ssl_certificate") != fullchain:
        return None
    if not await async_local_tls_ready(hass, port):
        return None
    await store.async_promote_pending()
    return "本机 TLS 已确认可用，已自动固化为正式 HTTP 配置"


def _bootstrap_guard(fullchain: str, key: str) -> tuple[bool, bool]:
    """Sync on-disk guard check; run in an executor job."""
    purged = (pathlib.Path(ACCOUNT_KEY_DIR) / PURGE_MARKER_FILE).exists()
    files_exist = (
        pathlib.Path(fullchain).exists() and pathlib.Path(key).exists()
    )
    return purged, files_exist


def _read_bootstrap_marker(path: pathlib.Path) -> dict:
    """Read the bootstrap marker file; run in an executor job."""
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return {}


async def async_maybe_enable_https(
    hass: HomeAssistant, fullchain: str, key: str
) -> str | None:
    """First-run bootstrap: point HA's HTTP config at our certificate."""
    purged, files_exist = await hass.async_add_executor_job(
        _bootstrap_guard, fullchain, key
    )
    if purged or not files_exist:
        return None
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        return None

    store = await async_get_and_load_store(hass)
    current = store.pending or store.stable
    if current.get("ssl_certificate") == fullchain and current.get("ssl_key") == key:
        return None
    if current.get("ssl_certificate"):
        _LOGGER.info(
            "HTTP 配置里已有其他证书（%s），不自动覆盖", current.get("ssl_certificate")
        )
        return None

    fingerprint = await hass.async_add_executor_job(_cert_fingerprint, fullchain)
    marker = pathlib.Path(ACCOUNT_KEY_DIR) / HTTPS_BOOTSTRAP_FILE
    previous = await hass.async_add_executor_job(
        _read_bootstrap_marker, marker
    )
    if previous.get("fingerprint") == fingerprint:
        return None

    await hass.async_add_executor_job(_validate_cert_pair, fullchain, key)

    config = dict(store.stable)
    config["ssl_certificate"] = fullchain
    config["ssl_key"] = key
    await store.async_set_pending(config)

    def _mark() -> None:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(
            json.dumps(
                {
                    "fingerprint": fingerprint,
                    "applied_at": datetime.now(timezone.utc).isoformat(),
                    "fullchain": fullchain,
                    "key": key,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    await hass.async_add_executor_job(_mark)
    return "已把证书写入 HTTP 配置（待重启生效），重启后会自动确认"


async def async_notify_manual_yaml(
    hass: HomeAssistant, fullchain: str, key: str, remove: bool = False
) -> None:
    """Ask the user to edit configuration.yaml themselves on older HA versions.

    This integration never rewrites the user's YAML; it only shows the exact
    two lines, like the Home Assistant documentation does.
    """
    lines = f"http:\n  ssl_certificate: {fullchain}\n  ssl_key: {key}"
    if remove:
        title = "HA SSL：请手动删除 configuration.yaml 里的证书配置"
        message = (
            "当前 Home Assistant 版本没有 HTTP 配置存储，集成不会改动你的 "
            "configuration.yaml。请自己把下面两行删掉：\n\n"
            f"```yaml\n{lines}\n```\n\n改完需要重启 Home Assistant 才生效。"
        )
    else:
        title = "HA SSL：请手动把证书写入 configuration.yaml"
        message = (
            "当前 Home Assistant 版本没有 HTTP 配置存储，集成不会改动你的 "
            "configuration.yaml。请自己在 `http:` 段里加上下面两行：\n\n"
            f"```yaml\n{lines}\n```\n\n改完需要重启 Home Assistant 才生效，"
            "重启后请改用 https 访问。"
        )
    await hass.services.async_call(
        "persistent_notification",
        "create",
        {
            "title": title,
            "notification_id": "ha_ssl_manual_yaml",
            "message": message,
        },
        blocking=False,
    )


async def async_apply_https_config(
    hass: HomeAssistant,
    fullchain: str,
    key: str,
    port: int | None = None,
    tls_profile: str | None = None,
) -> dict[str, Any]:
    """Write the certificate into whatever HTTP config this HA version uses.

    HA 2026.11 moved the HTTP config into a user-managed store
    (``.storage/http``); configuration.yaml is only migrated once and ignored
    afterwards. Newer versions therefore get a pending store config, older
    versions keep the configuration.yaml rewrite.
    """
    await hass.async_add_executor_job(_validate_cert_pair, fullchain, key)

    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError:
        # 旧版本没有 HTTP 配置存储，集成不再改写用户的 configuration.yaml，
        # 改为发持久通知把两行示例给用户，由用户自己加。
        await async_notify_manual_yaml(hass, fullchain, key)
        return {
            "mode": "manual",
            "message": (
                "当前 Home Assistant 版本需要手动修改 configuration.yaml，"
                "已发出通知列出需要添加的两行"
            ),
            "needs_restart": False,
        }

    store = await async_get_and_load_store(hass)
    wanted_port = _coerce_port(port) if port not in (None, "") else None
    def matches(cfg: dict[str, Any] | None) -> bool:
        return bool(cfg) and (
            cfg.get("ssl_certificate") == fullchain
            and cfg.get("ssl_key") == key
        )
    active_cfg = store.pending or store.stable or {}
    port_ok = (
        wanted_port is None
        or _coerce_port(active_cfg.get("server_port")) == wanted_port
    )
    # 只有“当前生效的配置”已经是这套证书（且端口也对）才算无需修改；
    # pending 匹配但 stable 仍是旧值时，必须重写 pending 并在重启后生效。
    if (
        matches(store.stable)
        and (store.pending is None or matches(store.pending))
        and port_ok
    ):
        return {
            "mode": "storage",
            "message": "HTTP 配置里已是这套证书，无需修改",
            "needs_restart": False,
        }

    config = dict(store.stable)
    config["ssl_certificate"] = fullchain
    config["ssl_key"] = key
    applied: list[str] = []
    ignored: list[str] = []
    for key_name, value in (
        ("server_port", wanted_port),
        ("ssl_profile", tls_profile),
    ):
        if value in (None, ""):
            continue
        # server_port 一定要写进去（用户就是要改端口）；其他键只改存储里
        # 真实存在的，避免写入未知键导致 HTTP 集成启动失败。
        if key_name in config or key_name == "server_port":
            config[key_name] = value
            applied.append(f"{key_name}={value}")
        else:
            ignored.append(key_name)
    await store.async_set_pending(config)
    message = (
        "已写入 HA 的 HTTP 配置存储（重启后生效；重启后请在 5 分钟内确认可访问并固化，否则会自动回退）"
    )
    if applied:
        message += "；同时调整 " + "、".join(applied)
    if ignored:
        message += "；当前存储未暴露 " + "、".join(ignored) + "，未改动"
    return {
        "mode": "storage",
        "message": message,
        "needs_restart": True,
        "applied": applied,
        "ignored": ignored,
    }


async def async_promote_https(hass: HomeAssistant) -> str:
    """Confirm the pending HTTP config so it does not auto-revert."""
    try:
        from homeassistant.components.http.config import (  # noqa: PLC0415
            async_get_and_load_store,
        )
    except ImportError as err:
        raise ValueError("当前 Home Assistant 版本不需要手动固化 HTTPS 配置") from err

    store = await async_get_and_load_store(hass)
    if store.pending is None:
        return "没有待确认的 HTTP 配置（当前已是固化状态）"
    await store.async_promote_pending()
    return "已固化为正式 HTTP 配置，自动回退已取消"

def _load_chain(fullchain: str) -> list[x509.Certificate]:
    """Parse every certificate in a PEM chain."""
    text = pathlib.Path(fullchain).read_text(encoding="utf-8")
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, flags=re.S
    )
    return [x509.load_pem_x509_certificate(block.encode()) for block in blocks]


def verify_installation(fullchain: str, key: str) -> dict[str, Any]:
    """Check the on-disk pair: key match, chain completeness and expiry."""
    result: dict[str, Any] = {
        "exists": pathlib.Path(fullchain).exists() and pathlib.Path(key).exists(),
        "key_match": False,
        "expired": None,
        "days_left": None,
        "chain_length": 0,
        "chain_ok": False,
        "san": [],
        "problems": [],
    }
    if not result["exists"]:
        result["problems"].append("证书或私钥文件不存在")
        return result

    try:
        chain = _load_chain(fullchain)
    except (OSError, ValueError) as err:
        result["problems"].append(f"证书无法解析：{err}")
        return result
    result["chain_length"] = len(chain)
    leaf = chain[0]
    try:
        result["san"] = [
            str(name)
            for name in leaf.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        ]
    except x509.ExtensionNotFound:
        result["san"] = []

    result["days_left"] = (
        leaf.not_valid_after_utc - datetime.now(timezone.utc)
    ).days
    result["expired"] = result["days_left"] < 0

    try:
        key_obj = serialization.load_pem_private_key(
            pathlib.Path(key).read_bytes(), password=None
        )
    except (OSError, ValueError, TypeError) as err:
        result["problems"].append(f"私钥无法解析：{err}")
        key_obj = None
    if key_obj is not None:
        result["key_match"] = (
            key_obj.public_key().public_numbers()
            == leaf.public_key().public_numbers()
        )
        if not result["key_match"]:
            result["problems"].append("私钥与证书不匹配")

    chain_ok = True
    for current, issuer in zip(chain, chain[1:], strict=False):
        if current.issuer != issuer.subject:
            chain_ok = False
            result["problems"].append("证书链顺序或内容不完整")
            break
    result["chain_ok"] = chain_ok and len(chain) >= 2
    if not result["chain_ok"] and chain_ok:
        result["problems"].append("证书链只有叶子证书，缺少中间证书")

    if result["expired"]:
        result["problems"].append("证书已过期")
    return result


def backup_certificate(
    fullchain: str, key: str, target_dir: str, stamp: str
) -> str:
    """Write a zip backup of the certificate pair and return its path."""
    import zipfile  # noqa: PLC0415

    pathlib.Path(target_dir).mkdir(parents=True, exist_ok=True)
    archive = os.path.join(target_dir, f"{BACKUP_FILE_PREFIX}_{stamp}.zip")
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.write(fullchain, "fullchain.pem")
        bundle.write(key, "privkey.pem")
    return archive


def restore_certificate(
    archive: str, fullchain: str, key: str
) -> dict[str, Any]:
    """Restore a certificate pair from a backup zip after validating it."""
    import zipfile  # noqa: PLC0415

    if not os.path.exists(archive):
        raise ValueError(f"备份文件不存在：{archive}")
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        if "fullchain.pem" not in names or "privkey.pem" not in names:
            raise ValueError("备份包里缺少 fullchain.pem 或 privkey.pem")
        cert_pem = bundle.read("fullchain.pem")
        key_pem = bundle.read("privkey.pem")

    tmp_dir = os.path.join(os.path.dirname(fullchain), ".restore")
    pathlib.Path(tmp_dir).mkdir(parents=True, exist_ok=True)
    tmp_cert = os.path.join(tmp_dir, "fullchain.pem")
    tmp_key = os.path.join(tmp_dir, "privkey.pem")
    pathlib.Path(tmp_cert).write_bytes(cert_pem)
    pathlib.Path(tmp_key).write_bytes(key_pem)
    _validate_cert_pair(tmp_cert, tmp_key)

    pathlib.Path(fullchain).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(fullchain).write_bytes(cert_pem)
    pathlib.Path(key).write_bytes(key_pem)
    info = verify_installation(fullchain, key)
    return {"path": fullchain, "verify": info}
