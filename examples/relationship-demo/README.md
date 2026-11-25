# Relationship intelligence demo

This source fixture demonstrates static relationships. Upload the enclosing ZIP to CyberScope; do not install or run this fixture. It has no database initialization, frontend build, authentication implementation, or live notification service.

Expected observations:

- `frontend/page.ts` imports an Axios client and calls `/api/v1/items` and `/api/v1/notify`.
- The main application mounts the router at `/api`, and the router adds `/v1`.
- `/items` calls `read_items`, which creates a SQLite connection.
- `/items` and `/notify` declare an HTTP bearer authentication dependency.
- `/health` has no recognized authentication declaration; its protection remains unresolved.
- `/notify` declares an HTTP call to `https://notifications.example.com`.

The graph should label cross-file path matches and route-to-database chains as inferred. No requests are sent to the example notification domain.
