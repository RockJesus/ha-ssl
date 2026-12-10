"""Shared contract for DNS providers used by the dns-01 challenge."""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from typing import Any

import aiohttp

_LOGGER = logging.getLogger(__name__)


class DnsProviderError(Exception):
    """Raised when a DNS provider rejects a call or lacks the zone."""

    def __init__(
        self,
        message: str,
        payload: dict[str, Any] | None = None,
        code: str | None = None,
        transient: bool = False,
        throttle: bool = False,
        invalid_auth: bool = False,
    ) -> None:
        """Store the raw payload and vendor error code for diagnostics."""
        super().__init__(message)
        self.payload = payload or {}
        self.code = code
        # True 表示"这次没问到答案"（超时/网络错/限流），而不是云端确实不对。
        self.transient = transient
        # True 表示这是配额/限流拒绝，需要按冷却处理，避免窗口内反复重试。
        self.throttle = throttle
        # True 表示凭据失效/无权限，应触发 HA 的重新认证流程（reauth）。
        self.invalid_auth = invalid_auth


def describe_network_error(err: BaseException, timeout: float) -> DnsProviderError:
    """Turn a transport failure into a provider error with a readable reason.

    ``asyncio.TimeoutError`` stringifies to an empty string, which used to leave
    the log line / entity attribute with no reason at all.
    """
    if isinstance(err, asyncio.TimeoutError):
        return DnsProviderError(
            f"接口超时（{timeout:g} 秒未响应），请检查网络或稍后重试",
            transient=True,
        )
    detail = str(err).strip() or type(err).__name__
    return DnsProviderError(f"网络错误：{detail}", transient=True)


_THROTTLE_CODES = {
    "throttling",
    "flowcontrol",
    "flowcontrolexceed",
    "quotaexceed",
    "throttling.exceed",
}
_THROTTLE_KEYWORDS = (
    "throttl",
    "flow control",
    "exceeded the maximum traffic",
    "too many",
    "rate limit",
)


def is_throttle_error(code: str | None, message: str) -> bool:
    """Whether the vendor reply is a quota / rate-limit refusal, not a real state."""
    code = (code or "").strip().lower()
    if code in _THROTTLE_CODES:
        return True
    text = message.lower()
    return any(keyword in text for keyword in _THROTTLE_KEYWORDS)


_AUTH_CODES = {
    "invalidaccesskeyid",
    "invalidaccesskeyid.notfound",
    "invalidaccesskeysecret",
    "invalidaccesskey",
    "signaturedoesnotmatch",
    "securitytokenexpired",
    "forbidden.ram",
}
_AUTH_KEYWORDS = (
    "invalid accesskey",
    "access key id",
    "signature does not match",
    "authentication failed",
    "authentication error",
    "鉴权失败",
    "登录失败",
    "login token",
    "invalid token",
    "token 无效",
)


def is_auth_error(
    code: str | None, message: str, status: int | None = None
) -> bool:
    """Whether the vendor reply means the stored credentials no longer work.

    Distinct from a transient network/rate-limit refusal: this one should
    escalate to Home Assistant's reauthentication flow instead of retrying.
    """
    code = (code or "").strip().lower()
    if code in _AUTH_CODES:
        return True
    if status == 401:
        return True
    text = (message or "").lower()
    if status == 403 and any(
        keyword in text for keyword in ("forbidden", "permission", "授权", "无权")
    ):
        return True
    return any(keyword in text for keyword in _AUTH_KEYWORDS)


class DnsProvider(ABC):
    """Everything the certificate manager needs from a DNS provider."""

    key: str = ""
    label: str = ""

    def __init__(self, session: aiohttp.ClientSession) -> None:
        """Keep the Home Assistant shared session."""
        self._session = session

    @abstractmethod
    async def async_find_zone(self, fqdn: str) -> tuple[str, str]:
        """Return (zone, relative prefix) for a fully qualified name.

        The lookup must go through the provider API, never through the host
        resolver: on many Home Assistant installations the local resolver is
        hijacked, which is exactly what breaks the official add-on.
        """

    @abstractmethod
    async def async_add_txt(self, zone: str, rr: str, value: str, ttl: int = 600) -> str:
        """Create a TXT record and return an opaque handle for deletion."""

    @abstractmethod
    async def async_delete_txt(self, handle: str) -> None:
        """Delete a record created earlier in this run."""

    async def async_list_txt(self, zone: str, rr: str) -> list[str]:
        """List TXT record handles at a relative name (best effort)."""
        return []

    async def async_clean_stale(self, zone: str, rr: str) -> None:
        """Remove leftover challenge records before writing a new one."""
        for handle in await self.async_list_txt(zone, rr):
            try:
                await self.async_delete_txt(handle)
            except DnsProviderError as err:
                _LOGGER.debug("清理旧 TXT 记录失败：%s", err)

    async def async_list_records(
        self, zone: str, rr: str, rtype: str = "A"
    ) -> list[dict[str, Any]]:
        """Return existing records at a relative name.

        Each entry is ``{"value": str, "handle": str, "ttl": int}``. An empty
        list means the name has no record of that type at all.
        """
        return []

    async def async_add_record(
        self, zone: str, rr: str, rtype: str, value: str, ttl: int = 600
    ) -> str:
        """Create a record and return an opaque handle."""
        raise DnsProviderError(f"{self.label} 不支持创建 {rtype} 记录")

    async def async_update_record(
        self,
        zone: str,
        rr: str,
        rtype: str,
        handle: str,
        value: str,
        ttl: int = 600,
    ) -> None:
        """Change the value of an existing record."""
        raise DnsProviderError(f"{self.label} 不支持修改 {rtype} 记录")

    async def async_delete_record(self, handle: str) -> None:
        """Delete a record; handles share the TXT helper format."""
        await self.async_delete_txt(handle)

    @staticmethod
    def _apex(rr: str) -> str:
        """Map the empty relative name to the provider's apex placeholder."""
        return rr

    def async_describe(self) -> str:
        """Human readable provider name for entities and logs."""
        return self.label

    @staticmethod
    def _zone_candidates(fqdn: str) -> list[tuple[str, int]]:
        """Split a name into candidate zones with their label offset."""
        labels = fqdn.strip().rstrip(".").split(".")
        return [(".".join(labels[index:]), index) for index in range(len(labels) - 1)]
