# PostureHound - Tool Threat Model

PostureHound processes an AzureHound collection, which is effectively a **map of every privilege relationship in a tenant**. A leaked or tampered collection - or a compromised instance of this tool - would hand an attacker a prioritised target list. The tool is therefore treated as holding sensitive data, even though it is read-only.

## Assets
- The uploaded AzureHound collection (directory objects, role assignments, ownership, credentials metadata).
- The derived assessment (Tier-0 set, attack paths, choke points) - a ready-made target list.

## Trust boundary
The only trusted input is the **user-uploaded file via the web app / CLI**. Everything in the collection is **untrusted data**, not instructions: it is parsed, never executed, and never used to drive network calls or filesystem access.

## Controls implemented (this build)

| Risk | Control |
|------|---------|
| SSRF / pivot via collection content | Collection content is never used to choose a URL. Outbound calls go only to Azure, Anthropic and Azure DevOps, when configured |
| Path traversal / arbitrary file read | API accepts only multipart uploads; no server path is taken from the user; no endpoint reads arbitrary paths |
| Data at rest | Scans, raw collections and AI traces are stored **unencrypted** under `PH_DATA_DIR`; restrict access and use disk encryption |
| Tenant data sent to the AI provider | Opt-in per scan; names and ids are replaced with tokens first (`PH_AI_PSEUDONYMISE`) |
| Unauthorised access | Sign-in required on every data route, with per-route role permissions |
| Oversized upload / DoS | Streamed size cap (`PH_MAX_UPLOAD_MB`, default 512) → `413` |
| Malformed input → info leak | Clean `400` with a short message; no stack traces returned |
| XSS in HTML report / UI | All values HTML-escaped; CSP allows only nonce-tagged and same-origin scripts; no external scripts/CDNs |
| Clickjacking | `X-Frame-Options: DENY`, `frame-ancestors 'none'` |
| MIME sniffing | `X-Content-Type-Options: nosniff` |
| Cached sensitive output | `Cache-Control: no-store` |
| API surface enumeration | OpenAPI schema and `/docs` disabled |
| Cross-origin abuse | No wildcard CORS; same-origin by default |

## Not implemented
- Encryption at rest for stored collections and graphs.
- Audit logging of uploads, scans, status changes and exports.

## Residual risk
Anyone who can read `PH_DATA_DIR` can read the full privilege map. The service speaks plain HTTP and binds to localhost by default; do not expose it without a TLS-terminating proxy.
