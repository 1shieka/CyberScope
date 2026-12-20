# Vulnerable notes demo

A small notes service with **deliberately planted security flaws**, for exploring CyberScope's findings. Upload [`../vulnerable-demo.zip`](../vulnerable-demo.zip) to CyberScope. Do not install, run or deploy this code.

Expected findings:

| Flaw | Where | Why it matters |
|---|---|---|
| SQL injection (CWE-89) | `GET /api/notes/search` → `store.search_notes` | The query parameter crosses a file boundary and is concatenated into SQL. |
| OS command injection (CWE-78) | `POST /api/admin/export` → `tools.export_archive` | A request value reaches `os.system`. Reachable without authentication. |
| Path traversal (CWE-22) | `GET /api/files/{name}` | The path parameter is joined into a filesystem path and opened. |
| SSRF (CWE-918) | `POST /api/webhooks/test` | The user chooses the full URL of a server-side request. It sits behind auth, so it ranks one level lower. |
| Unsafe deserialization (CWE-502) | `POST /api/import` | The request body is unpickled. |
| Hardcoded secret, permissive CORS, weak hash | `backend/main.py`, `backend/tools.py` | Configuration and cryptography patterns. |
| Missing authentication | `POST /api/admin/export`, `DELETE /api/notes` | Privileged and write routes without a recognized guard. |

`GET /api/notes/{note_id}` is the safe counterpart: it converts the id with `int()` and uses a parameterized query, so it produces no finding.

The frontend (`frontend/api.ts`) calls the search and export routes, so those findings list their frontend callers.
