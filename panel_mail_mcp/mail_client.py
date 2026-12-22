r"""Multi-provider mail client (QQ IMAP, NetEase 163 IMAP w/ ID, Outlook Graph API).

Safety guarantees:
  - No permanent DELETE HTTP call, no bare EXPUNGE, and no empty-trash operation.
  - IMAP moves use UID MOVE, falling back to UID COPY + \Deleted + selective UID EXPUNGE.
"""

from __future__ import annotations

import asyncio
import base64
import imaplib
import logging
import re
import time
from email import message_from_bytes
from email.header import decode_header, make_header
from email.message import Message
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote

import httpx

from .config import MailAccount, _compact_dict

logger = logging.getLogger("panel_mail_mcp.mail")

if "ID" not in imaplib.Commands:
    imaplib.Commands["ID"] = ("AUTH",)
if "MOVE" not in imaplib.Commands:
    imaplib.Commands["MOVE"] = ("SELECTED",)

# ---------------------------------------------------------------------------
# Multi-Provider Read-Only Mail Client (QQ IMAP, 163 IMAP w/ ID, Outlook Graph)
# ---------------------------------------------------------------------------


class _HTMLToTextParser(HTMLParser):
    """Lightweight stdlib HTML-to-plain-text stripper."""

    _SKIP_TAGS = {"script", "style", "head", "noscript"}
    _BLOCK_TAGS = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
        elif t in self._BLOCK_TAGS and self._skip_depth == 0:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t in self._BLOCK_TAGS and self._skip_depth == 0:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        cleaned = "\n".join(ln for ln in lines if ln)
        return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def _html_to_text(markup: str) -> str:
    parser = _HTMLToTextParser()
    parser.feed(markup)
    return parser.get_text()


def _decode_mime_header(value: str | None) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value))).strip()
    except Exception:
        return value.strip()


def _make_snippet(text: str, max_len: int = 160) -> str:
    one_line = re.sub(r"\s+", " ", text or "").strip()
    if len(one_line) <= max_len:
        return one_line
    return one_line[: max_len - 1].rstrip() + "…"


def _validate_imap_uid(uid: str) -> str:
    clean = uid.strip()
    if not re.fullmatch(r"\d+", clean):
        raise ValueError(f"Invalid IMAP UID '{clean}'; expected digits only.")
    return clean


def _escape_imap_quoted(value: str) -> str:
    clean = value.replace("\r", " ").replace("\n", " ")
    return clean.replace("\\", "\\\\").replace('"', '\\"')


def _extract_email_body_and_attachments(msg: Message) -> tuple[str, list[dict[str, Any]]]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get("Content-Disposition") or "").lower()
            filename = _decode_mime_header(part.get_filename())
            ctype = (part.get_content_type() or "application/octet-stream").lower()
            payload = part.get_payload(decode=True) or b""
            if filename or "attachment" in disp:
                attachments.append(
                    _compact_dict(
                        {
                            "name": filename or "attachment",
                            "size_bytes": len(payload),
                            "content_type": ctype,
                        }
                    )
                )
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                plain_parts.append(decoded)
            elif ctype == "text/html":
                html_parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        try:
            decoded = payload.decode(charset, errors="replace")
        except LookupError:
            decoded = payload.decode("utf-8", errors="replace")
        if (msg.get_content_type() or "").lower() == "text/html":
            html_parts.append(decoded)
        else:
            plain_parts.append(decoded)

    if plain_parts:
        body_text = "\n\n".join(p.strip() for p in plain_parts if p.strip())
    elif html_parts:
        body_text = _html_to_text("\n\n".join(html_parts))
    else:
        body_text = ""

    return body_text.strip(), attachments


def _send_imap_id(conn: imaplib.IMAP4_SSL, account: MailAccount) -> None:
    """Send RFC 2971 ID command required by NetEase 163 before SELECT."""
    contact = _escape_imap_quoted(account.email or "user@example.com")
    id_args = (
        f'("name" "3xui-mail-mcp" "version" "1.0.0" '
        f'"vendor" "personal" "contact" "{contact}")'
    )
    conn._simple_command("ID", id_args)


def _encode_imap_utf7(name: str) -> str:
    """Encode folder name to RFC 3501 modified UTF-7 (supports Chinese folder names)."""
    res: list[str] = []
    buf: list[str] = []

    def _flush() -> None:
        if not buf:
            return
        utf16 = "".join(buf).encode("utf-16-be")
        b64 = base64.b64encode(utf16).decode("ascii").rstrip("=").replace("/", ",")
        res.append(f"&{b64}-")
        buf.clear()

    for ch in name:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            _flush()
            res.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    _flush()
    return "".join(res)


def _decode_imap_utf7(raw: str) -> str:
    """Decode RFC 3501 modified UTF-7 folder name to Unicode."""
    res: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "&":
            res.append(ch)
            i += 1
            continue
        end = raw.find("-", i + 1)
        if end == -1:
            res.append(raw[i:])
            break
        if end == i + 1:
            res.append("&")
        else:
            b64 = raw[i + 1 : end].replace(",", "/")
            b64 += "=" * ((4 - len(b64) % 4) % 4)
            try:
                res.append(base64.b64decode(b64).decode("utf-16-be"))
            except Exception:
                res.append(raw[i : end + 1])
        i = end + 1
    return "".join(res)


def _quote_imap_mailbox(name: str) -> str:
    encoded = _encode_imap_utf7(name.strip())
    escaped = _escape_imap_quoted(encoded)
    return f'"{escaped}"'


def _imap_list_folders_raw(conn: imaplib.IMAP4_SSL) -> list[tuple[str, str]]:
    """Return list of (flags_lower, decoded_name) from IMAP LIST."""
    status, data = conn.list()
    if status != "OK" or not data:
        return []
    folders: list[tuple[str, str]] = []
    for entry in data:
        line = entry.decode("ascii", errors="ignore") if isinstance(entry, bytes) else str(entry)
        m = re.match(r'^\(([^)]*)\)\s+(?:"[^"]*"|NIL)\s+(.+)$', line.strip())
        if not m:
            continue
        flags = m.group(1).lower()
        name_raw = m.group(2).strip()
        if name_raw.startswith('"') and name_raw.endswith('"'):
            name_raw = name_raw[1:-1]
        folders.append((flags, _decode_imap_utf7(name_raw)))
    return folders


def _imap_detect_trash_folder(conn: imaplib.IMAP4_SSL, provider: str) -> str:
    """Auto-detect Trash / 已删除 / Deleted Messages folder for IMAP providers."""
    folders = _imap_list_folders_raw(conn)
    for flags, name in folders:
        if "\\trash" in flags:
            return name
    preferred = [
        "已删除",
        "已删除邮件",
        "Deleted Messages",
        "Deleted Items",
        "Trash",
        "回收站",
    ]
    by_lower = {name.lower(): name for _, name in folders}
    for cand in preferred:
        if cand.lower() in by_lower:
            return by_lower[cand.lower()]
    if provider == "qq":
        return "Deleted Messages"
    if provider == "163":
        return "已删除"
    return "Trash"


def _imap_has_capability(conn: imaplib.IMAP4_SSL, cap: str) -> bool:
    target = cap.upper().encode("ascii")
    caps = getattr(conn, "capabilities", ()) or ()
    return any(
        (c.upper() if isinstance(c, bytes) else str(c).upper().encode("ascii")) == target
        for c in caps
    )


def _imap_connect(
    account: MailAccount,
    folder: str,
    readonly: bool = True,
    timeout: float = 15.0,
) -> imaplib.IMAP4_SSL:
    conn = imaplib.IMAP4_SSL(account.imap_host, account.imap_port, timeout=timeout)
    try:
        conn.login(account.email, account.auth_code)
        try:
            # Refresh capabilities post-login so MOVE/UIDPLUS are detected accurately.
            conn.capability()
        except Exception as exc:
            logger.debug("Post-login CAPABILITY refresh failed for %s: %s", account.name, exc)
        if account.send_imap_id:
            _send_imap_id(conn, account)
        status, _ = conn.select(_quote_imap_mailbox(folder), readonly=readonly)
        if status != "OK":
            raise RuntimeError(f"IMAP SELECT '{folder}' failed ({status}).")
        return conn
    except Exception:
        try:
            conn.logout()
        except Exception:
            pass
        raise


def _imap_mark_read_sync(
    account: MailAccount,
    message_ids: list[str],
    read: bool,
    folder: str,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    conn = _imap_connect(account, folder, readonly=False, timeout=timeout)
    flag_op = "+FLAGS.SILENT" if read else "-FLAGS.SILENT"
    results: list[dict[str, Any]] = []
    try:
        for mid in message_ids:
            raw_uid = mid.strip()
            if not raw_uid:
                continue
            try:
                uid = _validate_imap_uid(raw_uid)
                st, _ = conn.uid("STORE", uid.encode("ascii"), flag_op, "(\\Seen)")
                ok = st == "OK"
                results.append(
                    _compact_dict(
                        {
                            "account": account.name,
                            "id": uid,
                            "action": "mark_read" if read else "mark_unread",
                            "folder": folder,
                            "ok": ok,
                            "error": None if ok else f"IMAP STORE returned {st}",
                        }
                    )
                )
            except Exception as exc:
                results.append(
                    {
                        "account": account.name,
                        "id": raw_uid,
                        "action": "mark_read" if read else "mark_unread",
                        "ok": False,
                        "error": account.redact(str(exc)),
                    }
                )
        return results
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def _imap_move_messages_sync(
    account: MailAccount,
    message_ids: list[str],
    target_folder: str | None,
    source_folder: str,
    action_label: str = "move",
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    r"""Safely move messages using UID MOVE or UID COPY + \Deleted + selective UID EXPUNGE.

    Never issues bare EXPUNGE or permanent delete.
    """
    conn = _imap_connect(account, source_folder, readonly=False, timeout=timeout)
    try:
        resolved_target = (
            target_folder.strip()
            if target_folder and target_folder.strip()
            else _imap_detect_trash_folder(conn, account.provider)
        )
        encoded_target = _quote_imap_mailbox(resolved_target)
        supports_move = _imap_has_capability(conn, "MOVE")
        supports_uidplus = _imap_has_capability(conn, "UIDPLUS")

        results: list[dict[str, Any]] = []
        for mid in message_ids:
            raw_uid = mid.strip()
            if not raw_uid:
                continue
            try:
                uid = _validate_imap_uid(raw_uid)
                if supports_move:
                    st, _ = conn.uid("MOVE", uid.encode("ascii"), encoded_target)
                    ok = st == "OK"
                    results.append(
                        _compact_dict(
                            {
                                "account": account.name,
                                "id": uid,
                                "action": action_label,
                                "from_folder": source_folder,
                                "to_folder": resolved_target,
                                "method": "uid_move",
                                "ok": ok,
                                "error": None if ok else f"IMAP MOVE returned {st}",
                            }
                        )
                    )
                    continue

                st_copy, _ = conn.uid("COPY", uid.encode("ascii"), encoded_target)
                if st_copy != "OK":
                    results.append(
                        {
                            "account": account.name,
                            "id": uid,
                            "action": action_label,
                            "from_folder": source_folder,
                            "to_folder": resolved_target,
                            "ok": False,
                            "error": f"IMAP COPY returned {st_copy}",
                        }
                    )
                    continue

                st_del, _ = conn.uid("STORE", uid.encode("ascii"), "+FLAGS.SILENT", "(\\Deleted)")
                if st_del != "OK":
                    results.append(
                        {
                            "account": account.name,
                            "id": uid,
                            "action": action_label,
                            "from_folder": source_folder,
                            "to_folder": resolved_target,
                            "method": "copy_only",
                            "ok": False,
                            "source_flagged_deleted": False,
                            "error": f"Copied to destination, but IMAP STORE \\Deleted returned {st_del}",
                        }
                    )
                    continue

                expunged = False
                if supports_uidplus:
                    st_exp, _ = conn.uid("EXPUNGE", uid.encode("ascii"))
                    expunged = st_exp == "OK"
                results.append(
                    _compact_dict(
                        {
                            "account": account.name,
                            "id": uid,
                            "action": action_label,
                            "from_folder": source_folder,
                            "to_folder": resolved_target,
                            "method": "copy_uid_expunge" if expunged else "copy_flag_deleted",
                            "ok": True,
                            "source_flagged_deleted": not expunged,
                        }
                    )
                )
            except Exception as exc:
                results.append(
                    {
                        "account": account.name,
                        "id": raw_uid,
                        "action": action_label,
                        "from_folder": source_folder,
                        "to_folder": resolved_target,
                        "ok": False,
                        "error": account.redact(str(exc)),
                    }
                )
        return results
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def _imap_list_messages_sync(
    account: MailAccount,
    limit: int,
    unread_only: bool,
    query: str,
    folder: str,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    conn = _imap_connect(account, folder, timeout=timeout)
    try:
        criteria: list[str] = ["UNSEEN"] if unread_only else ["ALL"]
        q_clean = query.strip()
        if q_clean and q_clean.isascii():
            # Keep ASCII-safe IMAP SEARCH; for non-ASCII fall back to local filtering.
            escaped = _escape_imap_quoted(q_clean)
            criteria = criteria + ["TEXT", f'"{escaped}"'] if unread_only else ["TEXT", f'"{escaped}"']
        status, data = conn.uid("SEARCH", None, *criteria)
        if status != "OK" or not data or not data[0]:
            return []

        uids = data[0].split()
        # Fetch newest first (slice a modest buffer when filtering non-ASCII locally)
        local_q = q_clean.lower() if q_clean and not q_clean.isascii() else ""
        scan_count = max(limit * 4, 40) if local_q else limit
        target_uids = list(reversed(uids[-scan_count:]))

        items: list[dict[str, Any]] = []
        for raw_uid in target_uids:
            uid_str = raw_uid.decode("ascii", errors="ignore")
            st, msg_data = conn.uid("FETCH", raw_uid, "(FLAGS BODY.PEEK[])")
            if st != "OK" or not msg_data:
                continue
            flags_blob = b""
            raw_bytes = b""
            for part in msg_data:
                if isinstance(part, tuple) and len(part) >= 2:
                    flags_blob += part[0] or b""
                    raw_bytes = part[1] or b""
            if not raw_bytes:
                continue
            msg = message_from_bytes(raw_bytes)
            subject = _decode_mime_header(msg.get("Subject"))
            sender = _decode_mime_header(msg.get("From"))
            date_str = _decode_mime_header(msg.get("Date"))
            body_text, _ = _extract_email_body_and_attachments(msg)
            if local_q and local_q not in f"{subject} {sender} {body_text}".lower():
                continue
            unread = b"\\Seen" not in flags_blob
            items.append(
                _compact_dict(
                    {
                        "account": account.name,
                        "id": uid_str,
                        "subject": subject or "(no subject)",
                        "from": sender,
                        "date": date_str,
                        "unread": unread,
                        "snippet": _make_snippet(body_text),
                    }
                )
            )
            if len(items) >= limit:
                break
        return items
    finally:
        try:
            conn.logout()
        except Exception:
            pass


def _imap_read_message_sync(
    account: MailAccount,
    message_id: str,
    folder: str,
    max_chars: int,
    timeout: float = 15.0,
) -> dict[str, Any]:
    uid = _validate_imap_uid(message_id)
    conn = _imap_connect(account, folder, timeout=timeout)
    try:
        st, msg_data = conn.uid("FETCH", uid.encode("ascii"), "(FLAGS BODY.PEEK[])")
        if st != "OK" or not msg_data:
            raise RuntimeError(f"Message UID '{uid}' not found in '{folder}'.")
        flags_blob = b""
        raw_bytes = b""
        for part in msg_data:
            if isinstance(part, tuple) and len(part) >= 2:
                flags_blob += part[0] or b""
                raw_bytes = part[1] or b""
        if not raw_bytes:
            raise RuntimeError(f"Message UID '{uid}' had empty content.")

        msg = message_from_bytes(raw_bytes)
        body_text, attachments = _extract_email_body_and_attachments(msg)
        truncated = len(body_text) > max_chars
        if truncated:
            body_text = body_text[:max_chars].rstrip() + "…"

        return _compact_dict(
            {
                "account": account.name,
                "id": uid,
                "folder": folder,
                "subject": _decode_mime_header(msg.get("Subject")) or "(no subject)",
                "from": _decode_mime_header(msg.get("From")),
                "to": _decode_mime_header(msg.get("To")),
                "date": _decode_mime_header(msg.get("Date")),
                "unread": b"\\Seen" not in flags_blob,
                "body": body_text,
                "truncated": truncated if truncated else None,
                "attachments": attachments if attachments else None,
            }
        )
    finally:
        try:
            conn.logout()
        except Exception:
            pass


class MailClient:
    """Unified async read-only client for QQ IMAP, 163 IMAP, and Outlook Graph API."""

    def __init__(self, timeout: float = 15.0) -> None:
        self._timeout = timeout
        self._outlook_tokens: dict[str, tuple[str, float]] = {}
        self._outlook_locks: dict[str, asyncio.Lock] = {}

    async def _get_outlook_access_token(self, account: MailAccount) -> str:
        cached = self._outlook_tokens.get(account.name)
        if cached and time.time() < cached[1] - 60:
            return cached[0]

        lock = self._outlook_locks.setdefault(account.name, asyncio.Lock())
        async with lock:
            cached = self._outlook_tokens.get(account.name)
            if cached and time.time() < cached[1] - 60:
                return cached[0]

            token_url = f"https://login.microsoftonline.com/{quote(account.tenant_id, safe='')}/oauth2/v2.0/token"
            form: dict[str, str] = {
                "client_id": account.client_id,
                "grant_type": "refresh_token",
                "refresh_token": account.refresh_token,
                "scope": "https://graph.microsoft.com/Mail.ReadWrite offline_access",
            }
            if account.client_secret:
                form["client_secret"] = account.client_secret

            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(token_url, data=form)
                if resp.status_code != 200:
                    raise RuntimeError(
                        account.redact(
                            f"Outlook token refresh failed (HTTP {resp.status_code}): {resp.text[:300]}"
                        )
                    )
                body = resp.json()
            access_token = str(body.get("access_token") or "")
            expires_in = int(body.get("expires_in") or 3600)
            if not access_token:
                raise RuntimeError("Outlook token refresh response missing access_token.")
            self._outlook_tokens[account.name] = (access_token, time.time() + expires_in)
            return access_token

    async def _outlook_list_messages(
        self,
        account: MailAccount,
        limit: int,
        unread_only: bool,
        query: str,
        folder: str,
    ) -> list[dict[str, Any]]:
        token = await self._get_outlook_access_token(account)
        resolved = self._resolve_outlook_folder(folder)
        url = f"https://graph.microsoft.com/v1.0/me/mailFolders/{quote(resolved, safe='')}/messages"
        params: dict[str, str] = {
            "$top": str(limit),
            "$select": "id,subject,from,receivedDateTime,isRead,bodyPreview",
        }
        if query.strip():
            params["$search"] = f'"{query.strip()}"'
        else:
            params["$orderby"] = "receivedDateTime desc"
            if unread_only:
                params["$filter"] = "isRead eq false"

        headers = {"Authorization": f"Bearer {token}"}
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.get(url, headers=headers, params=params)
            if resp.status_code != 200:
                raise RuntimeError(
                    account.redact(
                        f"Outlook Graph list failed (HTTP {resp.status_code}): {resp.text[:300]}"
                    )
                )
            values = resp.json().get("value") or []

        items: list[dict[str, Any]] = []
        for m in values:
            if unread_only and m.get("isRead") is True:
                continue
            from_addr = ((m.get("from") or {}).get("emailAddress") or {})
            sender = (
                f"{from_addr.get('name')} <{from_addr.get('address')}>"
                if from_addr.get("name") and from_addr.get("address")
                else (from_addr.get("address") or from_addr.get("name") or "")
            )
            items.append(
                _compact_dict(
                    {
                        "account": account.name,
                        "id": str(m.get("id") or ""),
                        "subject": str(m.get("subject") or "(no subject)"),
                        "from": sender,
                        "date": str(m.get("receivedDateTime") or ""),
                        "unread": not bool(m.get("isRead", True)),
                        "snippet": _make_snippet(str(m.get("bodyPreview") or "")),
                    }
                )
            )
            if len(items) >= limit:
                break
        return items

    async def _outlook_read_message(
        self, account: MailAccount, message_id: str, max_chars: int
    ) -> dict[str, Any]:
        token = await self._get_outlook_access_token(account)
        headers = {"Authorization": f"Bearer {token}"}
        msg_url = f"https://graph.microsoft.com/v1.0/me/messages/{quote(message_id, safe='')}"
        params = {
            "$select": "id,subject,from,toRecipients,receivedDateTime,isRead,body,hasAttachments"
        }
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            resp = await client.get(msg_url, headers=headers, params=params)
            if resp.status_code != 200:
                raise RuntimeError(
                    account.redact(
                        f"Outlook Graph read failed (HTTP {resp.status_code}): {resp.text[:300]}"
                    )
                )
            m = resp.json()
            attachments: list[dict[str, Any]] = []
            if m.get("hasAttachments"):
                att_resp = await client.get(
                    f"{msg_url}/attachments",
                    headers=headers,
                    params={"$select": "name,size,contentType"},
                )
                if att_resp.status_code == 200:
                    for a in att_resp.json().get("value") or []:
                        attachments.append(
                            _compact_dict(
                                {
                                    "name": str(a.get("name") or "attachment"),
                                    "size_bytes": a.get("size"),
                                    "content_type": str(a.get("contentType") or ""),
                                }
                            )
                        )

        body_obj = m.get("body") or {}
        raw_content = str(body_obj.get("content") or "")
        body_text = (
            _html_to_text(raw_content)
            if str(body_obj.get("contentType") or "").lower() == "html"
            else raw_content.strip()
        )
        truncated = len(body_text) > max_chars
        if truncated:
            body_text = body_text[:max_chars].rstrip() + "…"

        from_addr = ((m.get("from") or {}).get("emailAddress") or {})
        sender = (
            f"{from_addr.get('name')} <{from_addr.get('address')}>"
            if from_addr.get("name") and from_addr.get("address")
            else (from_addr.get("address") or from_addr.get("name") or "")
        )
        to_list = [
            str(((r.get("emailAddress") or {}).get("address") or ""))
            for r in (m.get("toRecipients") or [])
        ]
        return _compact_dict(
            {
                "account": account.name,
                "id": str(m.get("id") or message_id),
                "subject": str(m.get("subject") or "(no subject)"),
                "from": sender,
                "to": ", ".join(t for t in to_list if t),
                "date": str(m.get("receivedDateTime") or ""),
                "unread": not bool(m.get("isRead", True)),
                "body": body_text,
                "truncated": truncated if truncated else None,
                "attachments": attachments if attachments else None,
            }
        )

    async def list_messages(
        self,
        account: MailAccount,
        *,
        limit: int = 10,
        unread_only: bool = False,
        query: str = "",
        folder: str = "INBOX",
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 50))
        if account.provider == "outlook":
            return await self._outlook_list_messages(
                account, safe_limit, unread_only, query, folder
            )
        return await asyncio.to_thread(
            _imap_list_messages_sync,
            account,
            safe_limit,
            unread_only,
            query,
            folder,
            self._timeout,
        )

    async def read_message(
        self,
        account: MailAccount,
        *,
        message_id: str,
        folder: str = "INBOX",
        max_chars: int = 4000,
    ) -> dict[str, Any]:
        safe_max = max(200, min(int(max_chars), 20000))
        if account.provider == "outlook":
            return await self._outlook_read_message(account, message_id, safe_max)
        return await asyncio.to_thread(
            _imap_read_message_sync, account, message_id, folder, safe_max, self._timeout
        )

    @staticmethod
    def _resolve_outlook_folder(folder: str) -> str:
        mapping = {
            "inbox": "inbox",
            "收件箱": "inbox",
            "sent": "sentitems",
            "sentitems": "sentitems",
            "已发送": "sentitems",
            "drafts": "drafts",
            "草稿": "drafts",
            "junk": "junkemail",
            "junkemail": "junkemail",
            "垃圾邮件": "junkemail",
            "trash": "deleteditems",
            "deleted": "deleteditems",
            "deleteditems": "deleteditems",
            "deleted items": "deleteditems",
            "已删除": "deleteditems",
            "archive": "archive",
            "归档": "archive",
        }
        return mapping.get(folder.strip().lower(), folder.strip())

    async def mark_read(
        self,
        account: MailAccount,
        *,
        message_ids: list[str],
        read: bool = True,
        folder: str = "INBOX",
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        clean_ids = [m.strip() for m in message_ids if str(m).strip()]
        action_name = "mark_read" if read else "mark_unread"
        if dry_run:
            return [
                {
                    "account": account.name,
                    "id": mid,
                    "action": action_name,
                    "folder": folder,
                    "dry_run": True,
                    "ok": True,
                }
                for mid in clean_ids
            ]

        if account.provider == "outlook":
            token = await self._get_outlook_access_token(account)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            results: list[dict[str, Any]] = []
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                for mid in clean_ids:
                    url = f"https://graph.microsoft.com/v1.0/me/messages/{quote(mid, safe='')}"
                    resp = await client.patch(url, headers=headers, json={"isRead": bool(read)})
                    ok = resp.status_code == 200
                    results.append(
                        _compact_dict(
                            {
                                "account": account.name,
                                "id": mid,
                                "action": action_name,
                                "ok": ok,
                                "error": None
                                if ok
                                else account.redact(f"HTTP {resp.status_code}: {resp.text[:200]}"),
                            }
                        )
                    )
            return results

        return await asyncio.to_thread(
            _imap_mark_read_sync, account, clean_ids, read, folder, self._timeout
        )

    async def move_messages(
        self,
        account: MailAccount,
        *,
        message_ids: list[str],
        target_folder: str | None,
        source_folder: str = "INBOX",
        dry_run: bool = False,
        action_label: str = "move",
    ) -> list[dict[str, Any]]:
        clean_ids = [m.strip() for m in message_ids if str(m).strip()]
        if dry_run:
            preview_target = (
                target_folder.strip()
                if target_folder and target_folder.strip()
                else ("deleteditems" if account.provider == "outlook" else "auto-trash")
            )
            return [
                {
                    "account": account.name,
                    "id": mid,
                    "action": action_label,
                    "from_folder": source_folder,
                    "to_folder": preview_target,
                    "dry_run": True,
                    "ok": True,
                }
                for mid in clean_ids
            ]

        if account.provider == "outlook":
            token = await self._get_outlook_access_token(account)
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            dest = (
                self._resolve_outlook_folder(target_folder)
                if target_folder and target_folder.strip()
                else "deleteditems"
            )
            results: list[dict[str, Any]] = []
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                for mid in clean_ids:
                    url = f"https://graph.microsoft.com/v1.0/me/messages/{quote(mid, safe='')}/move"
                    resp = await client.post(url, headers=headers, json={"destinationId": dest})
                    ok = resp.status_code in {200, 201}
                    results.append(
                        _compact_dict(
                            {
                                "account": account.name,
                                "id": mid,
                                "action": action_label,
                                "from_folder": source_folder,
                                "to_folder": dest,
                                "ok": ok,
                                "error": None
                                if ok
                                else account.redact(f"HTTP {resp.status_code}: {resp.text[:200]}"),
                            }
                        )
                    )
            return results

        return await asyncio.to_thread(
            _imap_move_messages_sync,
            account,
            clean_ids,
            target_folder,
            source_folder,
            action_label,
            self._timeout,
        )
