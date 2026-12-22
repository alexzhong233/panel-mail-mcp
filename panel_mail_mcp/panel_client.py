"""Async client for 2S-UI / S-UI (Sing-Box) and 3x-ui / x-ui (Xray) panels."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config import PanelNode, _compact_dict, _redact_node_text

logger = logging.getLogger("panel_mail_mcp.panel")

_SENSITIVE_RAW_KEYS = {
    "password",
    "pass",
    "privatekey",
    "private_key",
    "psk",
    "secret",
    "api_token",
    "token",
    "uuid",
    "id",
    "shortids",
    "short_ids",
    "users",
    "auth",
}


def _sanitize_raw(value: Any, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys from raw panel JSON returned when detail=True."""
    if _depth > 8:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if kl in _SENSITIVE_RAW_KEYS and kl != "id":
                out[k] = "[REDACTED]"
            elif kl == "id" and isinstance(v, str) and len(v) >= 16:
                out[k] = "[REDACTED]"
            elif kl == "settings" and isinstance(v, str) and v.strip().startswith("{"):
                try:
                    parsed = json.loads(v)
                    out[k] = _sanitize_raw(parsed, _depth + 1)
                except Exception:
                    out[k] = "[REDACTED]"
            else:
                out[k] = _sanitize_raw(v, _depth + 1)
        return out
    if isinstance(value, list):
        return [_sanitize_raw(item, _depth + 1) for item in value]
    return value


def _bytes_to_gb(val: int | float | None) -> float:
    return round(float(val or 0) / (1024**3), 2)


def _bytes_to_mb(val: int | float | None) -> float:
    return round(float(val or 0) / (1024**2), 1)


def _pct(used: int | float | None, total: int | float | None) -> float | None:
    if not total:
        return None
    return round((float(used or 0) / float(total)) * 100.0, 1)


def _format_uptime(seconds: int | float | None) -> str | None:
    if seconds is None:
        return None
    sec = max(0, int(seconds))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{mins}m")
    return " ".join(parts)


def _format_expiry_ms(expiry_ms: int | float | None) -> str | None:
    if not expiry_ms or expiry_ms <= 0:
        return None
    try:
        dt = datetime.fromtimestamp(float(expiry_ms) / 1000.0, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return None


def _extract_clients_compact(inbound: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract compact per-client traffic summaries (no UUIDs/passwords/secrets)."""
    client_stats = inbound.get("clientStats") or []
    stats_by_email: dict[str, dict[str, Any]] = {}
    if isinstance(client_stats, list):
        for st in client_stats:
            if isinstance(st, dict) and st.get("email"):
                stats_by_email[str(st["email"])] = st

    settings_clients: list[dict[str, Any]] = []
    raw_settings = inbound.get("settings")
    if isinstance(raw_settings, str) and raw_settings.strip():
        try:
            parsed = json.loads(raw_settings)
            if isinstance(parsed, dict) and isinstance(parsed.get("clients"), list):
                settings_clients = [c for c in parsed["clients"] if isinstance(c, dict)]
        except Exception as exc:
            logger.debug("Failed to parse inbound settings JSON: %s", exc)
    elif isinstance(raw_settings, dict) and isinstance(raw_settings.get("clients"), list):
        settings_clients = [c for c in raw_settings["clients"] if isinstance(c, dict)]

    results: list[dict[str, Any]] = []
    seen_emails: set[str] = set()

    def _build(
        email: str, st: dict[str, Any] | None, cfg_client: dict[str, Any] | None
    ) -> dict[str, Any]:
        up = int((st or {}).get("up") or 0)
        down = int((st or {}).get("down") or 0)
        total_limit = int((st or {}).get("total") or (cfg_client or {}).get("totalGB") or 0)
        expiry = (st or {}).get("expiryTime")
        if not expiry and cfg_client:
            expiry = cfg_client.get("expiryTime")
        enable = (
            st.get("enable")
            if st is not None and "enable" in st
            else (cfg_client.get("enable", True) if cfg_client else True)
        )
        return _compact_dict(
            {
                "email": email,
                "enable": bool(enable),
                "up_gb": _bytes_to_gb(up),
                "down_gb": _bytes_to_gb(down),
                "total_gb": _bytes_to_gb(up + down),
                "limit_gb": _bytes_to_gb(total_limit) if total_limit > 0 else None,
                "expiry": _format_expiry_ms(expiry),
            }
        )

    for c in settings_clients:
        email = str(c.get("email") or "").strip()
        if not email:
            continue
        seen_emails.add(email)
        results.append(_build(email, stats_by_email.get(email), c))

    for email, st in stats_by_email.items():
        if email not in seen_emails:
            results.append(_build(email, st, None))

    return results


_CSRF_META_RE = re.compile(
    r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_CSRF_INPUT_RE = re.compile(
    r'name=["\'](?:_csrf|csrf_token|csrfToken)["\'][^>]+value=["\']([^"\']+)["\']',
    re.IGNORECASE,
)


def _extract_csrf_from_html(page_html: str) -> str:
    for pattern in (_CSRF_META_RE, _CSRF_INPUT_RE):
        match = pattern.search(page_html)
        if match:
            return match.group(1).strip()
    return ""


def _origin_headers(node: PanelNode) -> dict[str, str]:
    parsed = urlsplit(node.base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else node.base_url
    return {"Origin": origin, "Referer": f"{node.base_url}/"}


class PanelClient:
    """Async client supporting 2S-UI / S-UI (Sing-Box) and 3x-ui / x-ui (Xray) panels."""

    def __init__(self, timeout: float = 12.0) -> None:
        self._timeout = timeout

    async def _fetch_csrf_token(self, client: httpx.AsyncClient, node: PanelNode) -> str:
        try:
            resp = await client.get(f"{node.base_url}/csrf-token")
            if resp.status_code == 200:
                header_tok = resp.headers.get("x-csrf-token", "").strip()
                if header_tok:
                    return header_tok
                ctype = resp.headers.get("content-type", "").lower()
                if "json" in ctype:
                    body = resp.json()
                    if isinstance(body, dict):
                        for key in ("csrfToken", "csrf_token", "token"):
                            val = body.get(key)
                            if isinstance(val, str) and val.strip():
                                return val.strip()
                        obj = body.get("obj")
                        if isinstance(obj, str) and obj.strip():
                            return obj.strip()
                        if isinstance(obj, dict):
                            for key in ("csrfToken", "csrf_token", "token"):
                                val = obj.get(key)
                                if isinstance(val, str) and val.strip():
                                    return val.strip()
                else:
                    text = resp.text.strip()
                    if text and "<" not in text and len(text) < 256:
                        return text
        except Exception as exc:
            logger.debug("CSRF endpoint fetch failed for %s: %s", node.name, _redact_node_text(str(exc), node))

        try:
            page = await client.get(f"{node.base_url}/")
            if page.status_code == 200:
                header_tok = page.headers.get("x-csrf-token", "").strip()
                if header_tok:
                    return header_tok
                token = _extract_csrf_from_html(page.text)
                if token:
                    return token
        except Exception as exc:
            logger.debug("CSRF HTML fallback failed for %s: %s", node.name, _redact_node_text(str(exc), node))
        return ""

    async def _login_xui(self, client: httpx.AsyncClient, node: PanelNode) -> str:
        csrf_token = await self._fetch_csrf_token(client, node)
        headers = {"X-CSRF-Token": csrf_token} if csrf_token else {}
        resp = await client.post(
            f"{node.base_url}/login",
            data={"username": node.username, "password": node.password},
            headers=headers,
        )
        resp.raise_for_status()
        try:
            body = resp.json()
        except Exception as exc:
            raise RuntimeError(
                f"Node '{node.name}' login did not return JSON (HTTP {resp.status_code})."
            ) from exc
        if not body.get("success", False):
            msg = _redact_node_text(str(body.get("msg", "unknown error")), node)
            raise RuntimeError(f"Node '{node.name}' login failed: {msg}")
        return csrf_token

    async def _login_sui_session(self, client: httpx.AsyncClient, node: PanelNode) -> dict[str, str]:
        """Log in to 2S-UI / S-UI /api/login (required for cluster & targetStats endpoints)."""
        if not node.has_session_creds:
            raise RuntimeError(
                f"Node '{node.name}' requires 'username' and 'password' in its node config for 2S-UI /api/ session endpoints."
            )
        headers = _origin_headers(node)
        resp = await client.post(
            f"{node.base_url}/api/login",
            data={"user": node.username, "pass": node.password},
            headers=headers,
        )
        resp.raise_for_status()
        body = resp.json()
        if not isinstance(body, dict) or not body.get("success", False):
            msg = _redact_node_text(str((body or {}).get("msg", "login failed")), node)
            raise RuntimeError(f"Node '{node.name}' 2S-UI session login failed: {msg}")
        return headers

    async def _get_json(
        self, client: httpx.AsyncClient, node: PanelNode, paths: list[str]
    ) -> dict[str, Any]:
        last_error: str = "no endpoint matched"
        headers: dict[str, str] = {}
        relogged_in = False

        if node.api_token:
            if node.is_sui:
                headers["Token"] = node.api_token
            else:
                headers["Authorization"] = f"Bearer {node.api_token}"
        elif node.is_sui:
            headers = await self._login_sui_session(client, node)
        else:
            csrf = await self._login_xui(client, node)
            if csrf:
                headers["X-CSRF-Token"] = csrf

        for path in paths:
            try:
                resp = await client.get(f"{node.base_url}{path}", headers=headers)
                if resp.status_code in {401, 403} and not node.api_token and not relogged_in:
                    relogged_in = True
                    if node.is_sui:
                        headers = await self._login_sui_session(client, node)
                    else:
                        csrf = await self._login_xui(client, node)
                        headers = {"X-CSRF-Token": csrf} if csrf else {}
                    resp = await client.get(f"{node.base_url}{path}", headers=headers)

                if resp.status_code == 404:
                    continue
                resp.raise_for_status()
                body = resp.json()
                if isinstance(body, dict) and body.get("success", True):
                    return body
                last_error = _redact_node_text(
                    f"API {path} returned failure: {body.get('msg', 'unsuccessful response')}",
                    node,
                )
            except Exception as exc:
                last_error = _redact_node_text(str(exc), node)
        raise RuntimeError(
            f"Node '{node.name}' API call failed across {paths}: {last_error}"
        )

    async def fetch_traffic(self, node: PanelNode, detail: bool = False) -> dict[str, Any]:
        if node.is_sui:
            async with httpx.AsyncClient(
                verify=node.verify_tls, timeout=self._timeout, follow_redirects=False
            ) as client:
                inb_body = await self._get_json(client, node, ["/apiv2/inbounds", "/api/inbounds"])
                cl_body = await self._get_json(client, node, ["/apiv2/clients", "/api/clients"])
            inbounds = (inb_body.get("obj") or {}).get("inbounds") or []
            raw_clients = (cl_body.get("obj") or {}).get("clients") or []
            if not isinstance(inbounds, list):
                inbounds = []
            if not isinstance(raw_clients, list):
                raw_clients = []
            total_up = sum(int(c.get("up") or 0) for c in raw_clients if isinstance(c, dict))
            total_down = sum(int(c.get("down") or 0) for c in raw_clients if isinstance(c, dict))
            node_clients = [
                _compact_dict(
                    {
                        "email": str(c.get("name") or ""),
                        "enable": bool(c.get("enable", True)),
                        "up_gb": _bytes_to_gb(int(c.get("up") or 0)),
                        "down_gb": _bytes_to_gb(int(c.get("down") or 0)),
                        "total_gb": _bytes_to_gb(
                            int(c.get("up") or 0) + int(c.get("down") or 0)
                        ),
                    }
                )
                for c in raw_clients
                if isinstance(c, dict)
            ]
            items: list[dict[str, Any]] = []
            for ib in inbounds:
                if not isinstance(ib, dict):
                    continue
                ib_id = ib.get("id")
                matched_clients = [
                    c
                    for c in raw_clients
                    if isinstance(c, dict) and ib_id in (c.get("inbounds") or [])
                ]
                user_names = [str(c.get("name") or "") for c in matched_clients if c.get("name")]
                entry = _compact_dict(
                    {
                        "id": ib_id,
                        "tag": str(ib.get("tag") or "").strip(),
                        "protocol": str(ib.get("type") or "").strip(),
                        "port": ib.get("listen_port"),
                        "enable": bool(ib.get("enable", True)),
                        "client_count": len(matched_clients),
                        "active_client_count": sum(
                            1 for c in matched_clients if bool(c.get("enable", True))
                        ),
                        "users": user_names if user_names else None,
                    }
                )
                if detail:
                    entry["raw"] = _sanitize_raw(ib)
                items.append(entry)
            summary_row = _compact_dict(
                {
                    "node": node.name,
                    "region": node.region,
                    "panel_type": "sui",
                    "ok": True,
                    "inbound_count": len(items),
                    "client_count": len(node_clients),
                    "up_gb": _bytes_to_gb(total_up),
                    "down_gb": _bytes_to_gb(total_down),
                    "total_gb": _bytes_to_gb(total_up + total_down),
                    "clients": node_clients if node_clients else None,
                    "inbounds": items,
                }
            )
            return summary_row

        async with httpx.AsyncClient(
            verify=node.verify_tls, timeout=self._timeout, follow_redirects=False
        ) as client:
            body = await self._get_json(
                client,
                node,
                ["/panel/api/inbounds/list", "/xui/API/inbounds/"],
            )
        inbounds = body.get("obj") or []
        if not isinstance(inbounds, list):
            inbounds = []

        total_up = 0
        total_down = 0
        items = []
        for ib in inbounds:
            if not isinstance(ib, dict):
                continue
            up = int(ib.get("up") or 0)
            down = int(ib.get("down") or 0)
            total_up += up
            total_down += down

            clients = _extract_clients_compact(ib)
            active_clients = sum(1 for c in clients if c.get("enable"))
            entry = _compact_dict(
                {
                    "id": ib.get("id"),
                    "remark": str(ib.get("remark") or "").strip(),
                    "tag": str(ib.get("tag") or "").strip(),
                    "protocol": str(ib.get("protocol") or "").strip(),
                    "port": ib.get("port"),
                    "enable": bool(ib.get("enable", False)),
                    "up_gb": _bytes_to_gb(up),
                    "down_gb": _bytes_to_gb(down),
                    "total_gb": _bytes_to_gb(up + down),
                    "client_count": len(clients),
                    "active_client_count": active_clients,
                }
            )
            if clients:
                entry["clients"] = clients
            if detail:
                entry["raw"] = _sanitize_raw(ib)
            items.append(entry)

        return _compact_dict(
            {
                "node": node.name,
                "region": node.region,
                "panel_type": "xui",
                "ok": True,
                "inbound_count": len(items),
                "up_gb": _bytes_to_gb(total_up),
                "down_gb": _bytes_to_gb(total_down),
                "total_gb": _bytes_to_gb(total_up + total_down),
                "inbounds": items,
            }
        )

    async def fetch_status(self, node: PanelNode, detail: bool = False) -> dict[str, Any]:
        if node.is_sui:
            async with httpx.AsyncClient(
                verify=node.verify_tls, timeout=self._timeout, follow_redirects=False
            ) as client:
                body = await self._get_json(
                    client,
                    node,
                    [
                        "/apiv2/status?r=cpu,mem,dsk,net,sbd,sys",
                        "/api/status?r=cpu,mem,dsk,net,sbd,sys",
                    ],
                )
            obj = body.get("obj") or {}
            if not isinstance(obj, dict):
                obj = {}
            mem = obj.get("mem") or {}
            dsk = obj.get("dsk") or {}
            net = obj.get("net") or {}
            sbd = obj.get("sbd") or {}
            sys_info = obj.get("sys") or {}
            sbd_stats = sbd.get("stats") or {}
            mem_used = mem.get("current") or 0
            mem_total = mem.get("total") or 0
            disk_used = dsk.get("current") or 0
            disk_total = dsk.get("total") or 0
            boot_time = sys_info.get("bootTime")
            sys_uptime = (
                max(0, int(time.time()) - int(boot_time))
                if isinstance(boot_time, (int, float)) and boot_time > 0
                else None
            )
            uptime = obj.get("uptime") or sys_uptime or sbd_stats.get("Uptime")
            result = _compact_dict(
                {
                    "node": node.name,
                    "region": node.region,
                    "panel_type": "sui",
                    "ok": True,
                    "app_version": str(sys_info.get("appVersion") or "").strip(),
                    "core_version": str(sbd.get("version") or "").strip(),
                    "uptime": _format_uptime(uptime),
                    "core_state": "running" if sbd.get("running") else "stopped",
                    "xray_state": "running" if sbd.get("running") else "stopped",
                    "cpu_pct": round(float(obj.get("cpu") or 0), 1),
                    "mem_used_mb": _bytes_to_mb(mem_used),
                    "mem_total_mb": _bytes_to_mb(mem_total),
                    "mem_pct": _pct(mem_used, mem_total),
                    "disk_used_gb": _bytes_to_gb(disk_used) if disk_total else None,
                    "disk_total_gb": _bytes_to_gb(disk_total) if disk_total else None,
                    "disk_pct": _pct(disk_used, disk_total),
                    "net_sent_gb": _bytes_to_gb(net.get("sent") or 0),
                    "net_recv_gb": _bytes_to_gb(net.get("recv") or 0),
                }
            )
            if detail:
                result["raw"] = _sanitize_raw(obj)
            return result

        async with httpx.AsyncClient(
            verify=node.verify_tls, timeout=self._timeout, follow_redirects=False
        ) as client:
            body = await self._get_json(
                client,
                node,
                ["/panel/api/server/status", "/server/status"],
            )
        obj = body.get("obj") or {}
        if not isinstance(obj, dict):
            obj = {}

        mem = obj.get("mem") or {}
        disk = obj.get("disk") or {}
        xray = obj.get("xray") or {}
        net_traffic = obj.get("netTraffic") or {}
        uptime = obj.get("uptime")

        mem_used = mem.get("current") or 0
        mem_total = mem.get("total") or 0
        disk_used = disk.get("current") or 0
        disk_total = disk.get("total") or 0

        result = _compact_dict(
            {
                "node": node.name,
                "region": node.region,
                "panel_type": "xui",
                "ok": True,
                "uptime": _format_uptime(uptime),
                "core_state": str(xray.get("state") or "unknown"),
                "xray_state": str(xray.get("state") or "unknown"),
                "xray_version": str(xray.get("version") or "").strip(),
                "cpu_pct": round(float(obj.get("cpu") or 0), 1),
                "mem_used_mb": _bytes_to_mb(mem_used),
                "mem_total_mb": _bytes_to_mb(mem_total),
                "mem_pct": _pct(mem_used, mem_total),
                "disk_used_gb": _bytes_to_gb(disk_used),
                "disk_total_gb": _bytes_to_gb(disk_total),
                "disk_pct": _pct(disk_used, disk_total),
                "load_avg": obj.get("loads") if obj.get("loads") else None,
                "net_sent_gb": _bytes_to_gb(net_traffic.get("sent") or 0),
                "net_recv_gb": _bytes_to_gb(net_traffic.get("recv") or 0),
            }
        )
        if detail:
            result["raw"] = _sanitize_raw(obj)
        return result

    async def fetch_onlines(self, node: PanelNode) -> dict[str, Any]:
        """Fetch real-time online inbounds/users/IPs from a 2S-UI / S-UI node."""
        if not node.is_sui:
            return _compact_dict(
                {
                    "node": node.name,
                    "region": node.region,
                    "ok": False,
                    "error": "get_node_onlines is only supported on 2S-UI / S-UI nodes.",
                }
            )
        async with httpx.AsyncClient(
            verify=node.verify_tls, timeout=self._timeout, follow_redirects=False
        ) as client:
            onl_body = await self._get_json(client, node, ["/apiv2/onlines", "/api/onlines"])
            ips: list[Any] = []
            try:
                ip_body = await self._get_json(
                    client, node, ["/apiv2/onlineIps", "/api/onlineIps"]
                )
                raw_ips = (ip_body.get("obj") or {}).get("ips")
                if isinstance(raw_ips, list):
                    ips = raw_ips
            except Exception as exc:
                logger.debug("onlineIps fetch failed for %s: %s", node.name, _redact_node_text(str(exc), node))
        obj = onl_body.get("obj") or {}
        return _compact_dict(
            {
                "node": node.name,
                "region": node.region,
                "ok": True,
                "online_inbounds": obj.get("inbound") or [],
                "online_users": obj.get("user") or [],
                "online_outbounds": obj.get("outbound") or [],
                "online_ips": ips,
            }
        )

    async def fetch_target_stats(
        self, node: PanelNode, limit: int = 20
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Fetch top target domains & traffic breakdown from a 2S-UI node (/api/targetStats)."""
        if not node.is_sui:
            raise RuntimeError("targetStats is only supported on 2S-UI nodes.")
        clamped = max(1, min(int(limit), 100))
        async with httpx.AsyncClient(
            verify=node.verify_tls, timeout=self._timeout, follow_redirects=False
        ) as client:
            headers = await self._login_sui_session(client, node)
            try:
                resp = await client.get(
                    f"{node.base_url}/api/targetStats?limit={clamped}",
                    headers=headers,
                )
                resp.raise_for_status()
            except Exception as exc:
                raise RuntimeError(
                    _redact_node_text(f"targetStats request failed on '{node.name}': {exc}", node)
                ) from exc
            body = resp.json()
        if not isinstance(body, dict) or not body.get("success", False):
            msg = _redact_node_text(str((body or {}).get("msg", "failed")), node)
            raise RuntimeError(f"targetStats failed on '{node.name}': {msg}")
        obj = body.get("obj") or {}
        raw_items = obj.get("items") or []
        raw_summary = obj.get("summary") or {}
        total_up_bytes = int(raw_summary.get("totalUp") or 0)
        total_down_bytes = int(raw_summary.get("totalDown") or 0)
        total_bytes = int(
            raw_summary.get("total")
            or raw_summary.get("totalTraffic")
            or (total_up_bytes + total_down_bytes)
        )
        summary = _compact_dict(
            {
                "node": node.name,
                "region": node.region,
                "ok": True,
                "total_sites": int(raw_summary.get("totalSites") or obj.get("total") or len(raw_items)),
                "returned": len(raw_items),
                "total_up_gb": _bytes_to_gb(total_up_bytes),
                "total_down_gb": _bytes_to_gb(total_down_bytes),
                "total_gb": _bytes_to_gb(total_bytes),
            }
        )
        rows: list[dict[str, Any]] = []
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            rows.append(
                _compact_dict(
                    {
                        "target": str(it.get("target") or ""),
                        "up_mb": _bytes_to_mb(it.get("up") or 0),
                        "down_mb": _bytes_to_mb(it.get("down") or 0),
                        "total_mb": _bytes_to_mb(it.get("total") or 0),
                    }
                )
            )
        return summary, rows

    async def fetch_cluster_status(
        self, master: PanelNode, probe: bool = True
    ) -> list[dict[str, Any]]:
        """Query 2S-UI Multi-Node Cluster members from master and optionally probe live health."""
        if not master.is_sui:
            raise RuntimeError("Cluster inspection is only supported on 2S-UI master nodes.")
        async with httpx.AsyncClient(
            verify=master.verify_tls, timeout=max(self._timeout, 20.0), follow_redirects=False
        ) as client:
            headers = await self._login_sui_session(client, master)
            resp = await client.get(f"{master.base_url}/api/nodes", headers=headers)
            resp.raise_for_status()
            body = resp.json()
            if not isinstance(body, dict) or not body.get("success", False):
                msg = _redact_node_text(str((body or {}).get("msg", "failed")), master)
                raise RuntimeError(f"Failed to list cluster nodes on '{master.name}': {msg}")
            cluster_nodes = (body.get("obj") or {}).get("nodes") or []

            async def _probe_member(member: dict[str, Any]) -> dict[str, Any]:
                row: dict[str, Any] = {
                    "master": master.name,
                    "cluster_id": member.get("id"),
                    "name": member.get("name"),
                    "enable": bool(member.get("enable", True)),
                    "desc": member.get("desc") or None,
                    "dirty": bool(member.get("dirty", False)),
                }
                if not probe or not member.get("enable", True):
                    return _compact_dict(row)
                try:
                    t_resp = await client.post(
                        f"{master.base_url}/api/testNode",
                        data={"data": json.dumps(member, ensure_ascii=False)},
                        headers=headers,
                    )
                    t_resp.raise_for_status()
                    t_body = t_resp.json()
                    t_obj = (t_body or {}).get("obj") or {}
                    mem = t_obj.get("mem") or {}
                    row.update(
                        {
                            "ok": bool(t_body.get("success", False)),
                            "state": t_obj.get("state") or ("online" if t_body.get("success") else "offline"),
                            "latency_ms": t_obj.get("latency"),
                            "cpu_pct": round(float(t_obj.get("cpu") or 0), 1),
                            "mem_used_mb": _bytes_to_mb(mem.get("current") or 0),
                            "mem_total_mb": _bytes_to_mb(mem.get("total") or 0),
                            "app_version": t_obj.get("appVersion") or None,
                            "core_version": t_obj.get("coreVersion") or None,
                        }
                    )
                    if not t_body.get("success") and t_body.get("msg"):
                        row["error"] = _redact_node_text(str(t_body["msg"]).strip(), master)
                except Exception as exc:
                    row["ok"] = False
                    row["state"] = "error"
                    row["error"] = _redact_node_text(str(exc), master)
                return _compact_dict(row)

            results = await asyncio.gather(
                *(_probe_member(m) for m in cluster_nodes if isinstance(m, dict))
            )
            return list(results)

    async def reconcile_cluster(
        self, master: PanelNode, cluster_node_id: int = 0
    ) -> list[dict[str, Any]]:
        """Trigger 2S-UI @cluster user reconciliation on one or all enabled cluster nodes."""
        if not master.is_sui:
            raise RuntimeError("Cluster reconciliation is only supported on 2S-UI master nodes.")
        async with httpx.AsyncClient(
            verify=master.verify_tls, timeout=max(self._timeout, 25.0), follow_redirects=False
        ) as client:
            headers = await self._login_sui_session(client, master)
            resp = await client.get(f"{master.base_url}/api/nodes", headers=headers)
            resp.raise_for_status()
            body = resp.json()
            if not isinstance(body, dict) or not body.get("success", False):
                msg = _redact_node_text(str((body or {}).get("msg", "failed")), master)
                raise RuntimeError(f"Failed to list cluster nodes on '{master.name}': {msg}")
            cluster_nodes = (body.get("obj") or {}).get("nodes") or []
            targets = [
                m
                for m in cluster_nodes
                if isinstance(m, dict)
                and m.get("enable", True)
                and (cluster_node_id == 0 or int(m.get("id") or 0) == int(cluster_node_id))
            ]
            if not targets:
                return [
                    {
                        "master": master.name,
                        "ok": False,
                        "error": f"No enabled cluster node matched id={cluster_node_id}.",
                    }
                ]

            async def _sync(member: dict[str, Any]) -> dict[str, Any]:
                cid = int(member.get("id") or 0)
                try:
                    r = await client.post(
                        f"{master.base_url}/api/reconcileNode",
                        data={"id": str(cid)},
                        headers=headers,
                    )
                    r.raise_for_status()
                    rb = r.json()
                    return _compact_dict(
                        {
                            "master": master.name,
                            "cluster_id": cid,
                            "name": member.get("name"),
                            "ok": bool(rb.get("success", False)),
                            "msg": _redact_node_text(str(rb.get("msg") or "").strip(), master) or None,
                        }
                    )
                except Exception as exc:
                    return _compact_dict(
                        {
                            "master": master.name,
                            "cluster_id": cid,
                            "name": member.get("name"),
                            "ok": False,
                            "error": _redact_node_text(str(exc), master),
                        }
                    )

            return list(await asyncio.gather(*(_sync(m) for m in targets)))


# Backward-compatible alias
XuiClient = PanelClient
