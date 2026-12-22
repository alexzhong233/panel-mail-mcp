"""Configuration loading, data models, secret redaction, and JSONL formatting."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from starlette.requests import Request

logger = logging.getLogger("panel_mail_mcp.config")

# Token lifetimes (seconds)
AUTH_CODE_TTL_SECONDS = int(os.getenv("OAUTH_CODE_TTL", "300"))  # 5 minutes
ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("OAUTH_ACCESS_TOKEN_TTL", "3600"))  # 1 hour
REFRESH_TOKEN_TTL_SECONDS = int(os.getenv("OAUTH_REFRESH_TOKEN_TTL", "2592000"))  # 30 days
MAX_USED_CODES = 4096


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_bool(value: Any, default: bool = False) -> bool:
    """Safely parse JSON/env booleans so string 'false' evaluates to False."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    return default


def _normalize_base_url(raw: str) -> str:
    """Strip trailing slashes and an accidental trailing /panel segment."""
    url = raw.strip().rstrip("/")
    if url.endswith("/panel"):
        url = url[: -len("/panel")].rstrip("/")
    return url


def _public_origin(base_url: str) -> str:
    """Return scheme://host[:port] without secret webBasePath."""
    parsed = urlsplit(base_url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return "<redacted>"


def _compact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Drop None and empty-string keys for concise troubleshooting JSON."""
    return {k: v for k, v in data.items() if v is not None and v != ""}


def _to_jsonl(items: list[dict[str, Any]] | dict[str, Any]) -> str:
    """Format a dict or list of dicts as compact JSONL (one object per line)."""
    rows = [items] if isinstance(items, dict) else list(items)
    return "\n".join(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")) for obj in rows
    )


def _parse_jsonl_or_json_array(raw: str, label: str) -> list[dict[str, Any]]:
    """Parse either a JSON array ([...]) or JSONL (1 JSON object per line, # comments ok)."""
    text = raw.strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"{label} is not valid JSON array: {exc}") from exc
        if not isinstance(data, list):
            raise RuntimeError(f"{label} must be a JSON array or JSONL of objects.")
        for idx, item in enumerate(data):
            if not isinstance(item, dict):
                raise RuntimeError(f"{label}[{idx}] must be a JSON object.")
        return data

    items: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"{label} line {lineno} is not valid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise RuntimeError(f"{label} line {lineno} must be a JSON object.")
        items.append(obj)
    return items


def _read_config_source(
    file_env_names: tuple[str, ...],
    inline_env_names: tuple[str, ...],
) -> tuple[str, str]:
    """Return (raw_text, source_label) from the first populated file or inline env var."""
    for env_name in file_env_names:
        path = os.getenv(env_name, "").strip()
        if path:
            try:
                return Path(path).read_text(encoding="utf-8"), f"{env_name}({path})"
            except OSError as exc:
                raise RuntimeError(f"Failed to read {env_name}: {exc}") from exc
    for env_name in inline_env_names:
        raw = os.getenv(env_name, "").strip()
        if raw:
            return raw, env_name
    return "", ""


def _redact_secrets(text: str, secrets_list: list[str]) -> str:
    out = text
    for secret in secrets_list:
        if secret:
            out = out.replace(secret, "[REDACTED]")
    return out


def _redact_node_text(text: str, node: "PanelNode") -> str:
    """Strip api_token, password, and secret webBasePath from logs/errors."""
    out = _redact_secrets(text, [node.api_token, node.password])
    if node.base_url:
        out = out.replace(node.base_url, _public_origin(node.base_url))
        path = urlsplit(node.base_url).path.strip("/")
        if path:
            out = out.replace(f"/{path}", "/[REDACTED_PATH]")
            out = out.replace(path, "[REDACTED_PATH]")
    return out


def _normalize_panel_type(raw: str) -> str:
    val = raw.strip().lower()
    if val in {"sui", "s-ui", "2sui", "2s-ui"}:
        return "sui"
    return "xui"


@dataclass(frozen=True)
class PanelNode:
    name: str
    region: str
    base_url: str
    username: str = ""
    password: str = ""
    api_token: str = ""
    verify_tls: bool = True
    panel_type: str = "xui"  # "sui" (2S-UI / S-UI) or "xui" (3x-ui / x-ui)
    cluster_master: bool = False

    @property
    def is_sui(self) -> bool:
        return self.panel_type == "sui"

    @property
    def has_session_creds(self) -> bool:
        return bool(self.username and self.password)

    def sanitized(self) -> dict[str, Any]:
        return _compact_dict(
            {
                "name": self.name,
                "region": self.region,
                "panel_type": self.panel_type,
                "cluster_master": True if self.cluster_master else None,
                "origin": _public_origin(self.base_url),
                "auth_mode": "api_token" if self.api_token else "session_login",
                "session_capable": self.has_session_creds,
                "verify_tls": self.verify_tls,
            }
        )


# Backward-compatible alias
XuiNode = PanelNode


@dataclass(frozen=True)
class MailAccount:
    name: str
    provider: str  # "qq" | "163" | "outlook"
    email: str = ""
    imap_host: str = ""
    imap_port: int = 993
    auth_code: str = ""
    client_id: str = ""
    client_secret: str = ""
    refresh_token: str = ""
    tenant_id: str = "consumers"
    send_imap_id: bool = False

    def sanitized(self) -> dict[str, Any]:
        return _compact_dict(
            {
                "account": self.name,
                "provider": self.provider,
                "email": self.email,
                "auth_mode": "oauth2_graph" if self.provider == "outlook" else "imap_ssl",
                "status": "configured",
            }
        )

    def redact(self, text: str) -> str:
        return _redact_secrets(
            text, [self.auth_code, self.client_secret, self.refresh_token]
        )


@dataclass(frozen=True)
class AppConfig:
    mcp_auth_token: str
    oauth_client_id: str
    oauth_client_secret: str
    signing_secret: str
    public_base_url: str | None
    allow_dcr: bool
    allow_static_bearer: bool
    http_timeout: float
    nodes: list[PanelNode]
    mail_accounts: list[MailAccount]


def _panel_node_from_dict(
    item: dict[str, Any], label: str, default_name: str = ""
) -> PanelNode:
    name = str(item.get("name") or default_name).strip()
    base_url = _normalize_base_url(str(item.get("base_url", "")))
    api_token = str(item.get("api_token", "")).strip()
    username = str(item.get("username", "")).strip()
    password = str(item.get("password", ""))
    region = str(item.get("region", "")).strip()
    verify_tls = _parse_bool(item.get("verify_tls"), default=True)
    panel_type = _normalize_panel_type(str(item.get("panel_type", "xui")))
    cluster_master = _parse_bool(
        item.get("cluster_master") if "cluster_master" in item else item.get("master"),
        default=False,
    )
    if not name or not base_url:
        raise RuntimeError(f"{label} is missing required field(s): name, base_url.")
    parsed_url = urlsplit(base_url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        raise RuntimeError(
            f"{label} base_url must be a valid http:// or https:// URL."
        )
    if not api_token and (not username or not password):
        raise RuntimeError(
            f"{label} must provide either api_token or both username and password."
        )
    return PanelNode(
        name=name,
        region=region,
        base_url=base_url,
        username=username,
        password=password,
        api_token=api_token,
        verify_tls=verify_tls,
        panel_type=panel_type,
        cluster_master=cluster_master,
    )


def load_nodes() -> list[PanelNode]:
    nodes: list[PanelNode] = []
    seen_names: set[str] = set()

    # 1. Primary recommended: one single-JSON env var per node (`PANEL_NODE_<NAME>` or `XUI_NODE_<NAME>`)
    for key, val in sorted(os.environ.items()):
        suffix = ""
        for prefix in ("PANEL_NODE_", "XUI_NODE_"):
            if key.startswith(prefix):
                suffix = key[len(prefix) :].strip()
                break
        if not suffix:
            continue
        raw_val = val.strip()
        if not raw_val:
            continue
        try:
            obj = json.loads(raw_val)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"{key} is not valid JSON object: {exc}") from exc
        if not isinstance(obj, dict):
            raise RuntimeError(f"{key} must be a single JSON object.")
        node = _panel_node_from_dict(obj, key, default_name=suffix.lower())
        if node.name in seen_names:
            logger.warning("Duplicate node name '%s' from %s ignored.", node.name, key)
            continue
        seen_names.add(node.name)
        nodes.append(node)

    # 2. Backward-compatible JSONL / JSONL_FILE / JSON array
    raw, label = _read_config_source(
        ("PANEL_NODES_JSONL_FILE", "XUI_NODES_JSONL_FILE", "XUI_NODES_FILE"),
        ("PANEL_NODES_JSONL", "XUI_NODES_JSONL", "XUI_NODES_JSON"),
    )
    if raw:
        for idx, item in enumerate(_parse_jsonl_or_json_array(raw, label)):
            node = _panel_node_from_dict(item, f"{label}[{idx}]")
            if node.name in seen_names:
                logger.warning(
                    "Duplicate node name '%s' from %s[%d] ignored.", node.name, label, idx
                )
                continue
            seen_names.add(node.name)
            nodes.append(node)

    if not nodes:
        logger.warning(
            "No PANEL_NODE_*/XUI_NODE_*/XUI_NODES_JSONL configured; 0 nodes loaded."
        )
    return nodes


def _mail_account_from_dict(
    item: dict[str, Any],
    label: str,
    idx: int = 0,
    default_provider: str = "",
    default_name: str = "",
) -> MailAccount:
    provider = str(item.get("provider") or default_provider).strip().lower()
    if provider not in {"qq", "163", "outlook"}:
        raise RuntimeError(
            f"{label}[{idx}] unsupported provider '{provider}'. Expected qq, 163, or outlook."
        )
    name = str(item.get("account") or item.get("name") or default_name or provider).strip()
    email_addr = str(item.get("email", "")).strip()

    if provider == "outlook":
        client_id = str(item.get("client_id", "")).strip()
        refresh_token = str(item.get("refresh_token", "")).strip()
        if not client_id or not refresh_token:
            raise RuntimeError(
                f"{label}[{idx}] outlook account requires client_id and refresh_token."
            )
        return MailAccount(
            name=name,
            provider="outlook",
            email=email_addr,
            client_id=client_id,
            client_secret=str(item.get("client_secret", "")).strip(),
            refresh_token=refresh_token,
            tenant_id=str(item.get("tenant_id", "consumers")).strip() or "consumers",
        )

    default_host = "imap.qq.com" if provider == "qq" else "imap.163.com"
    auth_code = str(item.get("auth_code") or item.get("password") or "").strip()
    if not email_addr or not auth_code:
        raise RuntimeError(
            f"{label}[{idx}] {provider} account requires email and auth_code."
        )
    return MailAccount(
        name=name,
        provider=provider,
        email=email_addr,
        imap_host=str(item.get("imap_host", default_host)).strip() or default_host,
        imap_port=int(item.get("imap_port", 993)),
        auth_code=auth_code,
        send_imap_id=_parse_bool(item.get("send_imap_id"), default=(provider == "163")),
    )


def load_mail_accounts() -> list[MailAccount]:
    accounts: list[MailAccount] = []
    seen_names: set[str] = set()

    prefix_specs = (
        ("MAIL_ACCOUNT_", "", True),
        ("MAIL_QQ_", "qq", False),
        ("MAIL_163_", "163", False),
        ("MAIL_OUTLOOK_", "outlook", False),
    )
    for key, val in sorted(os.environ.items()):
        raw_val = val.strip()
        if not raw_val:
            continue
        for prefix, def_provider, strict_json in prefix_specs:
            if not key.startswith(prefix):
                continue
            suffix = key[len(prefix) :].strip()
            if not suffix:
                break
            if not strict_json and not raw_val.startswith("{"):
                break
            try:
                obj = json.loads(raw_val)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"{key} is not valid JSON object: {exc}") from exc
            if not isinstance(obj, dict):
                raise RuntimeError(f"{key} must be a single JSON object.")
            def_name = (
                suffix.lower() if not def_provider else f"{def_provider}_{suffix.lower()}"
            )
            acct = _mail_account_from_dict(
                obj, key, default_provider=def_provider, default_name=def_name
            )
            if acct.name in seen_names:
                logger.warning(
                    "Duplicate mail account '%s' from %s ignored.", acct.name, key
                )
                break
            seen_names.add(acct.name)
            accounts.append(acct)
            break

    raw, label = _read_config_source(
        ("MAIL_ACCOUNTS_JSONL_FILE", "MAIL_ACCOUNTS_FILE"),
        ("MAIL_ACCOUNTS_JSONL", "MAIL_ACCOUNTS_JSON"),
    )
    if raw:
        for idx, item in enumerate(_parse_jsonl_or_json_array(raw, label)):
            acct = _mail_account_from_dict(item, label, idx)
            if acct.name in seen_names:
                logger.warning(
                    "Duplicate mail account '%s' from %s[%d] ignored.",
                    acct.name,
                    label,
                    idx,
                )
                continue
            seen_names.add(acct.name)
            accounts.append(acct)

    qq_email = os.getenv("QQ_MAIL_EMAIL", "").strip()
    qq_code = os.getenv("QQ_MAIL_AUTH_CODE", "").strip()
    qq_name = os.getenv("QQ_MAIL_ACCOUNT_NAME", "qq").strip() or "qq"
    if qq_email and qq_code and qq_name not in seen_names:
        seen_names.add(qq_name)
        accounts.append(
            MailAccount(
                name=qq_name,
                provider="qq",
                email=qq_email,
                imap_host=os.getenv("QQ_MAIL_IMAP_HOST", "imap.qq.com").strip()
                or "imap.qq.com",
                imap_port=int(os.getenv("QQ_MAIL_IMAP_PORT", "993")),
                auth_code=qq_code,
                send_imap_id=False,
            )
        )

    m163_email = os.getenv("NETEASE_163_EMAIL", "").strip()
    m163_code = os.getenv("NETEASE_163_AUTH_CODE", "").strip()
    m163_name = os.getenv("NETEASE_163_ACCOUNT_NAME", "163").strip() or "163"
    if m163_email and m163_code and m163_name not in seen_names:
        seen_names.add(m163_name)
        accounts.append(
            MailAccount(
                name=m163_name,
                provider="163",
                email=m163_email,
                imap_host=os.getenv("NETEASE_163_IMAP_HOST", "imap.163.com").strip()
                or "imap.163.com",
                imap_port=int(os.getenv("NETEASE_163_IMAP_PORT", "993")),
                auth_code=m163_code,
                send_imap_id=True,
            )
        )

    out_cid = os.getenv("OUTLOOK_CLIENT_ID", "").strip()
    out_rt = os.getenv("OUTLOOK_REFRESH_TOKEN", "").strip()
    out_name = os.getenv("OUTLOOK_ACCOUNT_NAME", "outlook").strip() or "outlook"
    if out_cid and out_rt and out_name not in seen_names:
        seen_names.add(out_name)
        accounts.append(
            MailAccount(
                name=out_name,
                provider="outlook",
                email=os.getenv("OUTLOOK_EMAIL", "").strip(),
                client_id=out_cid,
                client_secret=os.getenv("OUTLOOK_CLIENT_SECRET", "").strip(),
                refresh_token=out_rt,
                tenant_id=os.getenv("OUTLOOK_TENANT_ID", "consumers").strip()
                or "consumers",
            )
        )

    return accounts


def load_config() -> AppConfig:
    legacy_token = os.getenv("MCP_AUTH_TOKEN", "").strip()
    client_id = (
        os.getenv("OAUTH_CLIENT_ID", "panel-mail-mcp-client").strip()
        or "panel-mail-mcp-client"
    )
    client_secret = os.getenv("OAUTH_CLIENT_SECRET", "").strip()
    if not client_secret:
        if legacy_token:
            logger.warning(
                "OAUTH_CLIENT_SECRET is unset; falling back to legacy MCP_AUTH_TOKEN."
            )
            client_secret = legacy_token
        else:
            raise RuntimeError(
                "OAUTH_CLIENT_SECRET environment variable is required for OAuth 2.0."
            )

    signing_secret = os.getenv("OAUTH_SIGNING_SECRET", "").strip() or client_secret
    public_base_url = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/") or None
    allow_dcr = _env_bool("ALLOW_DCR", default=False)
    allow_static_bearer = bool(legacy_token) and _env_bool(
        "ALLOW_STATIC_BEARER", default=False
    )
    http_timeout = float(
        os.getenv("PANEL_HTTP_TIMEOUT") or os.getenv("XUI_HTTP_TIMEOUT") or "12.0"
    )
    nodes = load_nodes()
    mail_accounts = load_mail_accounts()

    return AppConfig(
        mcp_auth_token=legacy_token,
        oauth_client_id=client_id,
        oauth_client_secret=client_secret,
        signing_secret=signing_secret,
        public_base_url=public_base_url,
        allow_dcr=allow_dcr,
        allow_static_bearer=allow_static_bearer,
        http_timeout=http_timeout,
        nodes=nodes,
        mail_accounts=mail_accounts,
    )


def get_public_base_url(request: Request, config: AppConfig) -> str:
    if config.public_base_url:
        return config.public_base_url
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
    host = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    if not proto:
        proto = request.url.scheme or "https"
    if not host:
        host = request.headers.get("host", "") or request.url.netloc
    return f"{proto}://{host}".rstrip("/")
