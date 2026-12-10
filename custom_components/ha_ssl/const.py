"""Constants for the ACME certificate integration."""

from __future__ import annotations

import json
import pathlib
from datetime import timedelta

try:
    INTEGRATION_VERSION = json.loads(
        (pathlib.Path(__file__).parent / "manifest.json").read_text(encoding="utf-8")
    )["version"]
except (OSError, ValueError, KeyError):
    INTEGRATION_VERSION = ""

DOMAIN = "ha_ssl"
MANUFACTURER = "HA SSL"

# 配置项
CONF_DOMAIN = "domain"
CONF_PROVIDER = "provider"
CONF_CERT_DIR = "cert_dir"
CONF_STAGING = "staging"
CONF_AUTO_RENEW = "auto_renew"
CONF_RENEW_DAYS = "renew_days"
CONF_RESTART_AFTER_RENEW = "restart_after_renew"
CONF_RESTART = "restart"

# 动态域名（DDNS）
CONF_DDNS_ENABLED = "ddns_enabled"
CONF_DDNS_RECORD = "ddns_record"
CONF_DDNS_INTERVAL = "ddns_interval"
CONF_DDNS_RECORD_TYPES = "ddns_record_types"
CONF_DDNS_CNAME_RECORD = "ddns_cname_record"
CONF_DDNS_CNAME_TARGET = "ddns_cname_target"
CONF_DDNS_RECORDS = "ddns_records"
CONF_DDNS_TTL = "ddns_ttl"
CONF_DDNS_NOTIFY = "ddns_notify"
CONF_DDNS_AUTO_SYNC = "ddns_auto_sync"

# 证书
CONF_CERT_DOMAINS = "cert_domains"
CONF_EXPIRY_ALERT_DAYS = "expiry_alert_days"
CONF_NOTIFY_WEBHOOK = "notify_webhook"
CONF_HTTPS_PORT = "https_port"
CONF_TLS_PROFILE = "tls_profile"

# 服务商凭据
CONF_ALIYUN_ACCESS_KEY_ID = "aliyun_access_key_id"
CONF_ALIYUN_ACCESS_KEY_SECRET = "aliyun_access_key_secret"
CONF_DNSPOD_TOKEN_ID = "dnspod_token_id"
CONF_DNSPOD_TOKEN = "dnspod_token"
CONF_CLOUDFLARE_API_TOKEN = "cloudflare_api_token"

# 服务商标识
PROVIDER_ALIYUN = "aliyun"
PROVIDER_DNSPOD = "dnspod"
PROVIDER_CLOUDFLARE = "cloudflare"
PROVIDER_OPTIONS = (PROVIDER_ALIYUN, PROVIDER_DNSPOD, PROVIDER_CLOUDFLARE)

# 默认值
DEFAULT_CERT_DIR = "/config/ssl"
FALLBACK_CERT_DIR = "/config/ssl"
DEFAULT_RENEW_DAYS = 30
DEFAULT_AUTO_RENEW = True
DEFAULT_RESTART_AFTER_RENEW = True
DEFAULT_STAGING = False
DEFAULT_WAIT_TIMEOUT = 300
DEFAULT_UPDATE_INTERVAL = timedelta(hours=6)

# DDNS
DEFAULT_DDNS_ENABLED = False
DEFAULT_DDNS_INTERVAL = 10
DDNS_MIN_INTERVAL = 5
DDNS_MAX_INTERVAL = 1440
# 旧版本默认间隔 5 分钟；升级到 10 分钟前用过 5 的条目自动迁移到新默认值。
LEGACY_DDNS_INTERVAL = 5
# 被限流后跳过解析接口的冷却分钟数，避免配额窗口内反复重试。
DDNS_THROTTLE_COOLDOWN = 10
DDNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "TXT")
DEFAULT_DDNS_RECORD_TYPES = ["A"]
DDNS_TTL = 600
DDNS_MIN_TTL = 60
DDNS_MAX_TTL = 86400
DEFAULT_DDNS_TTL = 600
DEFAULT_DDNS_NOTIFY = True
DEFAULT_DDNS_AUTO_SYNC = True
DDNS_ADDRESS_TYPES = ("A", "AAAA")
DEFAULT_EXPIRY_ALERT_DAYS = 7
DEFAULT_HTTPS_PORT = 8123
TLS_PROFILES = ("modern", "intermediate")
DEFAULT_TLS_PROFILE = "intermediate"
DDNS_HISTORY_LIMIT = 50
EVENT_DDNS_CHANGED = "ha_ssl_ddns_changed"
EVENT_CERT_ALERT = "ha_ssl_cert_alert"
PUBLIC_IP_TIMEOUT = 10
PUBLIC_IP_ENDPOINTS = (
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://ifconfig.me/ip",
    "https://ipinfo.io/ip",
)
PUBLIC_IPV6_ENDPOINTS = (
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://ifconfig.co/ip",
    "https://ipv6.ipinfo.io/ip",
)

CERT_FILE_NAME = "fullchain.pem"
KEY_FILE_NAME = "privkey.pem"
ACCOUNT_KEY_DIR = "/config/ha_ssl"
ACCOUNT_KEY_FILE = "account_key.pem"
PURGE_MARKER_FILE = "purged"
STATE_FILE = "state.json"

# ACME
ACME_DIRECTORY_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
ACME_DIRECTORY_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"
ACME_USER_AGENT = "home-assistant-ha-ssl"

# 阿里云 DNS
ALIYUN_DNS_ENDPOINT = "https://dns.aliyuncs.com/"
ALIYUN_DNS_VERSION = "2015-01-09"
ALIYUN_API_TIMEOUT = 20

# 腾讯云 DNSPod / Cloudflare
DNSPOD_ENDPOINT = "https://dnsapi.cn/"
CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
PROVIDER_API_TIMEOUT = 20

# DNS over HTTPS，用公共解析器验证 TXT 是否生效，不受本机解析器影响
DOH_RESOLVERS = (
    "https://223.5.5.5/resolve",
    "https://dns.alidns.com/resolve",
    "https://dns.google/resolve",
)

# 服务
SERVICE_RENEW = "renew"
SERVICE_CONFIGURE_HTTPS = "configure_https"
SERVICE_PROBE = "probe"
SERVICE_PROMOTE_HTTPS = "promote_https"
SERVICE_UPDATE_DDNS = "update_ddns"
SERVICE_DIAGNOSE = "diagnose"
SERVICE_VERIFY_CERT = "verify_cert"
SERVICE_BACKUP_CERT = "backup_cert"
SERVICE_RESTORE_CERT = "restore_cert"
SERVICE_PURGE = "purge"
ATTR_RESTART = "restart"

# 平台
PLATFORMS = ["sensor", "binary_sensor", "button", "switch"]
BACKUP_FILE_PREFIX = "ha_ssl_backup"
