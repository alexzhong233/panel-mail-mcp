# panel-mail-mcp — VPS Panel (`2S-UI` / `S-UI` / `3x-ui`) & Multi-Provider Mail Remote MCP Server

Slim, modular FastMCP Streamable HTTP server for Google Cloud Run (`min-instances=0`, minimal dependencies) with OAuth 2.0 + PKCE protection and compact JSONL tool outputs.

## Architecture

```text
server.py                  # Slim ASGI entrypoint (`uvicorn server:app`)
panel_mail_mcp/
├── config.py              # Env loading, node/mail models, secret redaction, JSONL helpers
├── oauth.py               # Streamlined OAuth 2.0 + PKCE, RFC 9728/8414 metadata, Bearer guard
├── panel_client.py        # Async client for 2S-UI / S-UI (Sing-Box) & 3x-ui (Xray) + cluster APIs
├── mail_client.py         # QQ IMAP, NetEase 163 IMAP (RFC 2971 ID), Outlook Graph API
└── mcp_tools.py           # FastMCP tool registration (panel + cluster + mail)
```

## Authentication (Streamlined OAuth 2.0 + PKCE)

- `/mcp` strictly requires a valid OAuth 2.0 Bearer access token (`401` + `WWW-Authenticate` when missing/invalid; exact `/mcp` normalized internally to avoid `307`).
- `GET /authorize` validates `client_id` (`OAUTH_CLIENT_ID`), `redirect_uri`, and PKCE parameters, then immediately issues a single-use authorization code (`302`) without a secondary manual password page.
- `POST /token` strictly verifies `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, PKCE `code_verifier`, and single-use JTI replay protection before issuing stateless HMAC-SHA256 access/refresh tokens.

## Configuration (One Single-JSON Env Var Per Item)

Configure nodes and mailboxes directly in Cloud Run **Variables & Secrets** or a local `env.yaml` (gitignored):

- **VPS Panel nodes (`PANEL_NODE_<NAME>` or `XUI_NODE_<NAME>`)** — set `"panel_type":"2sui"` (or `"sui"`) for `2S-UI` / `S-UI`, or omit/`"xui"` for `3x-ui`. Adding optional `"username"` + `"password"` on a `2S-UI` node enables `get_target_stats`, `get_cluster_status`, and `reconcile_cluster`:
  ```yaml
  XUI_NODE_TOKYO: '{"region":"JP","panel_type":"2sui","cluster_master":true,"base_url":"https://jp.example.com:2053/secret-path","api_token":"replace_token","username":"replace_user","password":"replace_pass","verify_tls":true}'
  XUI_NODE_US: '{"region":"US","panel_type":"2sui","base_url":"https://us.example.com:2053/secret-path","api_token":"replace_token","verify_tls":true}'
  ```
- **Mail accounts (`MAIL_ACCOUNT_<NAME>`)** — also accepts `MAIL_QQ_<NAME>`, `MAIL_163_<NAME>`, `MAIL_OUTLOOK_<NAME>`:
  ```yaml
  MAIL_ACCOUNT_QQ_MAIN: '{"provider":"qq","email":"you@qq.com","auth_code":"replace_auth_code"}'
  MAIL_ACCOUNT_163: '{"provider":"163","email":"you@163.com","auth_code":"replace_auth_code"}'
  MAIL_ACCOUNT_HOTMAIL_1: '{"provider":"outlook","email":"you@hotmail.com","client_id":"replace_cid","refresh_token":"replace_rt","tenant_id":"consumers"}'
  ```
- **Backward compatibility**: `PANEL_NODES_JSONL*`, `XUI_NODES_JSONL*`, `MAIL_ACCOUNTS_JSONL*`, and legacy `QQ_MAIL_*` / `NETEASE_163_*` / `OUTLOOK_*` env vars remain supported. See `env.example.txt`, `nodes.example.jsonl`, and `mail_accounts.example.jsonl`.

## MCP Tools (Compact JSONL Output: 1 JSON Object Per Line)

### VPS Panel & `2S-UI` Multi-Node Cluster
- `list_nodes` — list configured nodes (redacted, no secrets)
- `get_node_traffic(node_name, detail=False)` — per-node inbound & client traffic summary
- `get_all_traffic_summary(detail=False)` — aggregated traffic across all nodes
- `get_server_status(node_name="", detail=False)` — CPU, RAM, disk, uptime, Sing-Box/Xray state
- `xui_health_check(node_name="")` — one-shot online + `latency_ms` + system metrics + traffic summary
- `get_node_onlines(node_name="")` — real-time online inbounds, users, and client IPs (`2S-UI` / `S-UI`)
- `get_target_stats(node_name, limit=20)` — top destination domains & traffic breakdown (`2S-UI`)
- `get_cluster_status(node_name="", probe=True)` — inspect `2S-UI` Multi-Node Cluster members & live master→member latency/CPU/RAM/version
- `reconcile_cluster(node_name="", cluster_node_id=0)` — sync `@cluster` users from `2S-UI` master to one or all enabled cluster nodes (never touches remote local users)

### Multi-Provider Mail (Read + Safe Write — NO Permanent Delete)
- `mail_list_accounts`
- `mail_list_messages(account="", limit=10, unread_only=False, query="", folder="INBOX")`
- `mail_read_message(account, message_id, folder="INBOX", max_chars=4000)`
- `mail_mark_read(account, message_ids, read=True, folder="INBOX", dry_run=False)`
- `mail_move_folder(account, message_ids, target_folder, source_folder="INBOX", dry_run=False)` (supports Chinese IMAP folder names via RFC 3501 modified UTF-7)
- `mail_move_to_trash(account, message_ids, source_folder="INBOX", dry_run=False)` (auto-detects Trash / `已删除` / `Deleted Items`)

> **Safety**: No permanent `DELETE` HTTP call, no bare `EXPUNGE`, and no empty-trash tool exists anywhere in code. IMAP moves use `UID MOVE`, falling back to `UID COPY` + `+FLAGS.SILENT (\Deleted)` + selective `UID EXPUNGE` (RFC 4315) only.

## Cloud Run Deploy

```bash
gcloud run deploy xui-mcp \
  --source . \
  --region us-west1 \
  --allow-unauthenticated \
  --min-instances 0 \
  --env-vars-file env.yaml
```
