"""FastMCP tool registration for VPS Panel (2S-UI / S-UI / 3x-ui) and Mail."""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from typing import Any

from .config import AppConfig, MailAccount, PanelNode, _compact_dict, _redact_node_text, _to_jsonl
from .mail_client import MailClient
from .panel_client import PanelClient

logger = logging.getLogger("panel_mail_mcp.tools")
_MAX_MAIL_BATCH = 50


def build_mcp_server(config: AppConfig, panel: PanelClient, mail: MailClient) -> Any:
    from mcp.server.fastmcp import FastMCP  # type: ignore[import-not-found]

    init_params = inspect.signature(FastMCP.__init__).parameters
    kwargs: dict[str, Any] = {"name": "panel-mail-mcp"}
    if "instructions" in init_params:
        kwargs["instructions"] = (
            "VPS Panel (2S-UI / S-UI / 3x-ui) monitoring, 2S-UI Multi-Node Cluster inspection, "
            "and safe multi-provider Mail management (QQ / 163 / Outlook). "
            "All tools return compact JSONL (one JSON object per line)."
        )
    if "stateless_http" in init_params:
        kwargs["stateless_http"] = True
    if "streamable_http_path" in init_params:
        kwargs["streamable_http_path"] = "/"
    if "transport_security" in init_params:
        try:
            from mcp.server.transport_security import (  # type: ignore[import-not-found]
                TransportSecuritySettings,
            )

            kwargs["transport_security"] = TransportSecuritySettings(
                enable_dns_rebinding_protection=False
            )
        except Exception as exc:
            logger.warning("Could not configure TransportSecuritySettings: %s", exc)
    mcp = FastMCP(**kwargs)

    node_map = {n.name: n for n in config.nodes}
    mail_map = {a.name: a for a in config.mail_accounts}

    def _pick_cluster_master(node_name: str) -> PanelNode | None:
        target = node_name.strip()
        if target:
            return node_map.get(target)
        for n in config.nodes:
            if n.is_sui and n.cluster_master:
                return n
        for n in config.nodes:
            if n.is_sui and n.has_session_creds:
                return n
        for n in config.nodes:
            if n.is_sui:
                return n
        return None

    # --- VPS Panel Tools (2S-UI / S-UI / 3x-ui, compact JSONL output) ---

    @mcp.tool()
    async def list_nodes() -> str:
        """List all configured VPS panel nodes (2S-UI / S-UI / 3x-ui) as compact JSONL (no secrets)."""
        if not config.nodes:
            return _to_jsonl({"ok": True, "count": 0, "note": "No nodes configured."})
        return _to_jsonl([n.sanitized() for n in config.nodes])

    @mcp.tool()
    async def get_node_traffic(node_name: str, detail: bool = False) -> str:
        """Get traffic and inbound/client summaries for one node as compact JSONL.

        Line 1 is the node summary; subsequent lines are individual inbounds.
        Set detail=True only when redacted inbound JSON config is needed.
        """
        node = node_map.get(node_name.strip())
        if not node:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Unknown node '{node_name}'. Available: {sorted(node_map.keys())}",
                }
            )
        try:
            data = await panel.fetch_traffic(node, detail=detail)
            inbounds = data.pop("inbounds", [])
            return _to_jsonl([data, *inbounds])
        except Exception as exc:
            safe_err = _redact_node_text(str(exc), node)
            logger.error("Traffic fetch failed for node %s: %s", node.name, safe_err)
            return _to_jsonl({"node": node.name, "region": node.region, "ok": False, "error": safe_err})

    @mcp.tool()
    async def get_all_traffic_summary(detail: bool = False) -> str:
        """Get compact traffic summary across all configured VPS panel nodes as JSONL."""
        if not config.nodes:
            return _to_jsonl({"_summary": True, "count": 0, "total_gb": 0.0})

        async def _safe_fetch(node: PanelNode) -> dict[str, Any]:
            try:
                data = await panel.fetch_traffic(node, detail=detail)
                if not detail:
                    data = {k: v for k, v in data.items() if k != "inbounds"}
                return data
            except Exception as exc:
                safe_err = _redact_node_text(str(exc), node)
                logger.error("Traffic fetch failed for node %s: %s", node.name, safe_err)
                return {"node": node.name, "region": node.region, "ok": False, "error": safe_err}

        results = await asyncio.gather(*(_safe_fetch(n) for n in config.nodes))
        total_up = round(sum(float(r.get("up_gb", 0.0)) for r in results if r.get("ok")), 2)
        total_down = round(sum(float(r.get("down_gb", 0.0)) for r in results if r.get("ok")), 2)
        summary = {
            "_summary": True,
            "count": len(results),
            "up_gb": total_up,
            "down_gb": total_down,
            "total_gb": round(total_up + total_down, 2),
        }
        return _to_jsonl([*results, summary])

    @mcp.tool()
    async def get_server_status(node_name: str = "", detail: bool = False) -> str:
        """Get compact CPU, memory, disk, uptime, load, and core state (Sing-Box/Xray) as JSONL."""
        target = node_name.strip()
        if target:
            node = node_map.get(target)
            if not node:
                return _to_jsonl(
                    {
                        "ok": False,
                        "error": f"Unknown node '{target}'. Available: {sorted(node_map.keys())}",
                    }
                )
            try:
                return _to_jsonl(await panel.fetch_status(node, detail=detail))
            except Exception as exc:
                safe_err = _redact_node_text(str(exc), node)
                logger.error("Status fetch failed for node %s: %s", node.name, safe_err)
                return _to_jsonl({"node": node.name, "region": node.region, "ok": False, "error": safe_err})

        async def _safe_status(node: PanelNode) -> dict[str, Any]:
            try:
                return await panel.fetch_status(node, detail=detail)
            except Exception as exc:
                safe_err = _redact_node_text(str(exc), node)
                logger.error("Status fetch failed for node %s: %s", node.name, safe_err)
                return {"node": node.name, "region": node.region, "ok": False, "error": safe_err}

        results = await asyncio.gather(*(_safe_status(n) for n in config.nodes))
        return _to_jsonl(list(results))

    @mcp.tool()
    async def xui_health_check(node_name: str = "") -> str:
        """One-shot health check across one or all VPS panel nodes as compact JSONL.

        Returns online status, HTTP latency_ms, core state, CPU/RAM/disk/uptime, and traffic totals.
        """
        target = node_name.strip()
        if target:
            node = node_map.get(target)
            if not node:
                return _to_jsonl(
                    {
                        "ok": False,
                        "error": f"Unknown node '{target}'. Available: {sorted(node_map.keys())}",
                    }
                )
            selected = [node]
        else:
            selected = config.nodes

        if not selected:
            return _to_jsonl({"ok": True, "count": 0, "note": "No nodes configured."})

        async def _probe(node: PanelNode) -> dict[str, Any]:
            t0 = time.perf_counter()
            status_res, traffic_res = await asyncio.gather(
                panel.fetch_status(node, detail=False),
                panel.fetch_traffic(node, detail=False),
                return_exceptions=True,
            )
            latency_ms = int(round((time.perf_counter() - t0) * 1000))
            errors: list[str] = []
            row: dict[str, Any] = {
                "node": node.name,
                "region": node.region,
                "panel_type": node.panel_type,
                "ok": False,
                "latency_ms": latency_ms,
            }
            if isinstance(status_res, Exception):
                errors.append(f"status: {_redact_node_text(str(status_res), node)}")
            else:
                for k in (
                    "app_version",
                    "core_version",
                    "uptime",
                    "core_state",
                    "xray_state",
                    "xray_version",
                    "cpu_pct",
                    "mem_used_mb",
                    "mem_total_mb",
                    "mem_pct",
                    "disk_used_gb",
                    "disk_total_gb",
                    "disk_pct",
                ):
                    if k in status_res:
                        row[k] = status_res[k]

            if isinstance(traffic_res, Exception):
                errors.append(f"traffic: {_redact_node_text(str(traffic_res), node)}")
            else:
                for k in ("inbound_count", "up_gb", "down_gb", "total_gb"):
                    if k in traffic_res:
                        row[k] = traffic_res[k]

            if errors:
                row["error"] = "; ".join(errors)
                logger.error("Health check partial/full error for node %s: %s", node.name, row["error"])
            else:
                row["ok"] = True
            return _compact_dict(row)

        results = await asyncio.gather(*(_probe(n) for n in selected))
        return _to_jsonl(list(results))

    @mcp.tool()
    async def get_node_onlines(node_name: str = "") -> str:
        """Get real-time online inbounds, users, and client IPs on 2S-UI / S-UI nodes as JSONL."""
        target = node_name.strip()
        if target:
            node = node_map.get(target)
            if not node:
                return _to_jsonl(
                    {
                        "ok": False,
                        "error": f"Unknown node '{target}'. Available: {sorted(node_map.keys())}",
                    }
                )
            selected = [node]
        else:
            selected = [n for n in config.nodes if n.is_sui]

        if not selected:
            return _to_jsonl({"ok": True, "count": 0, "note": "No 2S-UI / S-UI nodes configured."})

        async def _safe_onlines(node: PanelNode) -> dict[str, Any]:
            try:
                return await panel.fetch_onlines(node)
            except Exception as exc:
                safe_err = _redact_node_text(str(exc), node)
                logger.error("Onlines fetch failed for node %s: %s", node.name, safe_err)
                return {"node": node.name, "region": node.region, "ok": False, "error": safe_err}

        results = await asyncio.gather(*(_safe_onlines(n) for n in selected))
        return _to_jsonl(list(results))

    @mcp.tool()
    async def get_target_stats(node_name: str, limit: int = 20) -> str:
        """Get top destination domains and traffic breakdown from a 2S-UI node as compact JSONL.

        Requires username and password configured on that 2S-UI node for /api/targetStats.
        """
        node = node_map.get(node_name.strip())
        if not node:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Unknown node '{node_name}'. Available: {sorted(node_map.keys())}",
                }
            )
        try:
            summary, rows = await panel.fetch_target_stats(node, limit=limit)
            return _to_jsonl([summary, *rows])
        except Exception as exc:
            safe_err = _redact_node_text(str(exc), node)
            logger.error("targetStats failed for node %s: %s", node.name, safe_err)
            return _to_jsonl({"node": node.name, "region": node.region, "ok": False, "error": safe_err})

    @mcp.tool()
    async def get_cluster_status(node_name: str = "", probe: bool = True) -> str:
        """Inspect 2S-UI Multi-Node Cluster members from the master node as compact JSONL.

        When probe=True, runs live master->member health checks (state, latency_ms, CPU, RAM, core_version).
        """
        master = _pick_cluster_master(node_name)
        if not master:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"No 2S-UI master node found (requested='{node_name}'). Available: {sorted(node_map.keys())}",
                }
            )
        try:
            rows = await panel.fetch_cluster_status(master, probe=probe)
            if not rows:
                return _to_jsonl({"master": master.name, "ok": True, "count": 0, "note": "No cluster nodes configured."})
            return _to_jsonl(rows)
        except Exception as exc:
            safe_err = _redact_node_text(str(exc), master)
            logger.error("Cluster status failed for master %s: %s", master.name, safe_err)
            return _to_jsonl({"master": master.name, "ok": False, "error": safe_err})

    @mcp.tool()
    async def reconcile_cluster(node_name: str = "", cluster_node_id: int = 0) -> str:
        """Sync @cluster users from the 2S-UI master to one (cluster_node_id) or all enabled cluster nodes.

        Only reconciles @cluster-scoped users; remote nodes' local users are never touched.
        """
        master = _pick_cluster_master(node_name)
        if not master:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"No 2S-UI master node found (requested='{node_name}'). Available: {sorted(node_map.keys())}",
                }
            )
        try:
            rows = await panel.reconcile_cluster(master, cluster_node_id=cluster_node_id)
            return _to_jsonl(rows)
        except Exception as exc:
            safe_err = _redact_node_text(str(exc), master)
            logger.error("Cluster reconcile failed for master %s: %s", master.name, safe_err)
            return _to_jsonl({"master": master.name, "ok": False, "error": safe_err})

    # --- Multi-Provider Mail Tools (compact JSONL output; NO permanent delete!) ---

    @mcp.tool()
    async def mail_list_accounts() -> str:
        """List configured mail accounts as compact JSONL (no secrets)."""
        if not config.mail_accounts:
            return _to_jsonl({"ok": True, "count": 0, "note": "No mail accounts configured."})
        return _to_jsonl([a.sanitized() for a in config.mail_accounts])

    @mcp.tool()
    async def mail_list_messages(
        account: str = "",
        limit: int = 10,
        unread_only: bool = False,
        query: str = "",
        folder: str = "INBOX",
    ) -> str:
        """List recent/unread/keyword-filtered emails as compact JSONL (1 line per message)."""
        target = account.strip()
        if target:
            acct = mail_map.get(target)
            if not acct:
                return _to_jsonl(
                    {
                        "ok": False,
                        "error": f"Unknown account '{target}'. Available: {sorted(mail_map.keys())}",
                    }
                )
            selected = [acct]
        else:
            selected = config.mail_accounts

        if not selected:
            return _to_jsonl({"ok": True, "count": 0, "note": "No mail accounts configured."})

        async def _safe_list(acct: MailAccount) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
            try:
                msgs = await mail.list_messages(
                    acct,
                    limit=limit,
                    unread_only=unread_only,
                    query=query,
                    folder=folder,
                )
                return msgs, None
            except Exception as exc:
                safe_err = acct.redact(str(exc))
                logger.error("Mail list failed for account %s: %s", acct.name, safe_err)
                return [], {"_error": True, "account": acct.name, "error": safe_err}

        outcomes = await asyncio.gather(*(_safe_list(a) for a in selected))
        rows: list[dict[str, Any]] = []
        for msgs, err in outcomes:
            rows.extend(msgs)
            if err:
                rows.append(err)
        if not rows:
            return _to_jsonl({"ok": True, "count": 0})
        return _to_jsonl(rows)

    @mcp.tool()
    async def mail_read_message(
        account: str,
        message_id: str,
        folder: str = "INBOX",
        max_chars: int = 4000,
    ) -> str:
        """Read a single email as compact JSONL plain text with attachment metadata only."""
        acct = mail_map.get(account.strip())
        if not acct:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Unknown account '{account}'. Available: {sorted(mail_map.keys())}",
                }
            )
        try:
            return _to_jsonl(
                await mail.read_message(
                    acct,
                    message_id=message_id.strip(),
                    folder=folder,
                    max_chars=max_chars,
                )
            )
        except Exception as exc:
            safe_err = acct.redact(str(exc))
            logger.error("Mail read failed for account %s: %s", acct.name, safe_err)
            return _to_jsonl({"account": acct.name, "ok": False, "error": safe_err})

    @mcp.tool()
    async def mail_mark_read(
        account: str,
        message_ids: list[str],
        read: bool = True,
        folder: str = "INBOX",
        dry_run: bool = False,
    ) -> str:
        """Batch mark emails as read (read=True) or unread (read=False). Supports dry_run preview."""
        if len(message_ids) > _MAX_MAIL_BATCH:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Too many message_ids ({len(message_ids)}); maximum per call is {_MAX_MAIL_BATCH}.",
                }
            )
        acct = mail_map.get(account.strip())
        if not acct:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Unknown account '{account}'. Available: {sorted(mail_map.keys())}",
                }
            )
        try:
            return _to_jsonl(
                await mail.mark_read(
                    acct,
                    message_ids=message_ids,
                    read=read,
                    folder=folder,
                    dry_run=dry_run,
                )
            )
        except Exception as exc:
            safe_err = acct.redact(str(exc))
            logger.error("Mail mark_read failed for account %s: %s", acct.name, safe_err)
            return _to_jsonl({"account": acct.name, "ok": False, "error": safe_err})

    @mcp.tool()
    async def mail_move_folder(
        account: str,
        message_ids: list[str],
        target_folder: str,
        source_folder: str = "INBOX",
        dry_run: bool = False,
    ) -> str:
        """Safely move emails to target_folder (supports Chinese IMAP folder names via RFC 3501 UTF-7)."""
        if len(message_ids) > _MAX_MAIL_BATCH:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Too many message_ids ({len(message_ids)}); maximum per call is {_MAX_MAIL_BATCH}.",
                }
            )
        acct = mail_map.get(account.strip())
        if not acct:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Unknown account '{account}'. Available: {sorted(mail_map.keys())}",
                }
            )
        try:
            return _to_jsonl(
                await mail.move_messages(
                    acct,
                    message_ids=message_ids,
                    target_folder=target_folder,
                    source_folder=source_folder,
                    dry_run=dry_run,
                    action_label="move",
                )
            )
        except Exception as exc:
            safe_err = acct.redact(str(exc))
            logger.error("Mail move failed for account %s: %s", acct.name, safe_err)
            return _to_jsonl({"account": acct.name, "ok": False, "error": safe_err})

    @mcp.tool()
    async def mail_move_to_trash(
        account: str,
        message_ids: list[str],
        source_folder: str = "INBOX",
        dry_run: bool = False,
    ) -> str:
        """Safely move emails to Trash / 已删除 / Deleted Items (NO permanent delete or empty trash)."""
        if len(message_ids) > _MAX_MAIL_BATCH:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Too many message_ids ({len(message_ids)}); maximum per call is {_MAX_MAIL_BATCH}.",
                }
            )
        acct = mail_map.get(account.strip())
        if not acct:
            return _to_jsonl(
                {
                    "ok": False,
                    "error": f"Unknown account '{account}'. Available: {sorted(mail_map.keys())}",
                }
            )
        try:
            return _to_jsonl(
                await mail.move_messages(
                    acct,
                    message_ids=message_ids,
                    target_folder=None,
                    source_folder=source_folder,
                    dry_run=dry_run,
                    action_label="move_to_trash",
                )
            )
        except Exception as exc:
            safe_err = acct.redact(str(exc))
            logger.error("Mail move_to_trash failed for account %s: %s", acct.name, safe_err)
            return _to_jsonl({"account": acct.name, "ok": False, "error": safe_err})

    return mcp
