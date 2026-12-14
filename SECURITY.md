# Security policy

CyberScope reads untrusted source code by design, so bugs in how it handles input matter.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub:
**Security → Report a vulnerability** on this repository ([private advisory form](https://github.com/1shieka/CyberScope/security/advisories/new)).

Include the CyberScope version or commit, a minimal reproduction (a small repository or ZIP is ideal), and the impact you observed. You can expect an acknowledgement within 7 days.

## In scope

- Code execution, file read/write or path traversal triggered by a submitted repository or ZIP (zip-slip, symlinks, archive bombs)
- Escaping the worker's resource limits or timeouts
- Leaking submitted secrets (credentials, tokens, connection strings) into stored results or the UI
- Cross-site request forgery or host-header issues against the local server
- XSS in the UI from crafted file names, routes or other scanned content

## Out of scope

- Missed or incorrect findings (false negatives/positives). Please open a normal issue for those.
- Running CyberScope on a public network without authentication. It is designed as single-user local software.

## Supported versions

Only the latest `main` receives security fixes while the project is pre-1.0.
