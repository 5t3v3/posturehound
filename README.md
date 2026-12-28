![PostureHound](banner.svg)

# PostureHound

**Read-only Azure / Entra identity attack-surface posture audit, driven by AzureHound collection data.**

Open source (MIT). Nothing is hardcoded to any tenant or vendor: every integration is optional and
configured from the in-app Settings screen or environment variables. Fork it and make it yours, see
[Configure it for your organisation](#configure-it-for-your-organisation).

> **New here?** Read the **[documentation](https://5t3v3.github.io/posturehound/)** — setup through your first scan.
>
> Quick start (Docker):
> ```bash
> cp .env.example .env
> docker compose up -d --build      # then open http://127.0.0.1:31337
> # first sign-in: admin / posturehound  → change it in Settings
> ```

Local multi-page web app: **Dashboard**, **New scan**, **History** (stored locally), and **Settings**
(Anthropic API key held in server memory only, never written to disk). To run without Docker, use
`./setup.sh && ./start.sh` and open `http://127.0.0.1:31013`.

The data layer is built against AzureHound v2's real output schema — the actual relationship kinds, the
per-resource RBAC assignment kinds (`AZSubscriptionRoleAssignment`, `AZKeyVaultRoleAssignment`, …),
GUID-referenced role definitions resolved via Azure's global built-in-role IDs, Graph app-role GUIDs, and
PIM-eligible (not just active) role assignments — so it parses genuine `azurehound` output, including
"shadow admin" paths that an active-roles-only view would miss entirely. Collect twice (a Microsoft Graph
token for the Entra plane and an Azure Management token for the resource plane, e.g. `ad.json` + `rm.json`)
and upload both together to merge.

PostureHound ingests an [AzureHound](https://github.com/SpecterOps/AzureHound) collection (its Azure
identity-graph JSON export) and evaluates the tenant's **identity security posture offline**: entry
points, misconfigurations, over-permissive service principals, lateral-movement opportunities, and
privilege-escalation chains to Tier-0.

> **Scope.** PostureHound assesses the **identity attack surface** visible in AzureHound data (directory
> roles, RBAC, app/SP permissions, ownership, group membership, Key Vault/storage access, managed identities,
> PIM eligibility). Live collection with a read-only service principal adds Conditional Access, tenant
> settings and Azure resource configuration. It is **not** a full CSPM: anything that was not collected is
> reported as **not assessed**, never as a pass. See the Coverage panel in every report.

## Example

The repo ships a fictitious tenant with deliberate misconfigurations:

```bash
PYTHONPATH=src python -m posturehound.cli scan docs/demo_collection.json --format html --out report.html
```

| Overview | Findings |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Findings](docs/screenshots/findings.png) |
| **Attack paths** | **Attack graph** |
| ![Attack paths](docs/screenshots/attack_paths.png) | ![Attack graph](docs/screenshots/attack_graph.png) |

---

## Configure it for your organisation

Every integration is **optional and blank by default**, so a fresh clone runs the deterministic engine
on an AzureHound upload with zero configuration. Turn on what you need from the in-app **Settings** screen
(grouped into **AI**, **Collection**, **Integrations**, **Account**) or via environment variables:

- **Anthropic API key** (optional) enables the AI analysis layer. Held in server memory only, never written
  to disk; set `ANTHROPIC_API_KEY` in `.env` or on the Settings page. Without a key the deterministic engine
  still runs in full.
- **AI vs. deterministic, chosen per scan.** Every scan path, file upload and live collection, offers two
  buttons: **(AI)** adds the correlated attack-chain narrative and cross-finding analysis, **(no AI)** runs
  the deterministic rule engine only, no key, no AI cost, fully offline.
- **Live Azure collection** (optional) points at a **read-only service principal** (Reader at the tenant root
  management group for the resource plane, plus directory read for the Entra plane) to collect the tenant
  directly, no AzureHound upload. Credentials come from `PH_ARG_TENANT_ID` / `PH_ARG_CLIENT_ID` /
  `PH_ARG_CLIENT_SECRET` or the Settings form. See [`docs/AZURE_SP_SETUP.md`](docs/AZURE_SP_SETUP.md).
- **Azure DevOps** (optional) raises a work item from any finding, with severity-driven SLA target dates.
  Org URL / project / area path / tags / default assignee live in Settings; the PAT is read only from
  `PH_ADO_PAT` and is never stored on disk.
- **Users, roles & permissions.** Multi-user with per-screen RBAC. The first admin is `admin` /
  `posturehound`, change it immediately; create roles and users from the **Users & Roles** screen. Three
  roles are built in: Administrator, Analyst and Viewer.

---

## How findings are produced

Two layers, working together:

1. **Deterministic rules** (215): 116 over the identity graph, 82 over Azure resource configuration and 17 over
   tenant identity settings. The last two groups need live collection. These always run, and they are the only
   layer a **no-AI** scan uses. Browse them on the in-app **Rules** page. Findings map to the CIS Azure
   Foundations Benchmark v3.0.0 on the **Compliance** page.
2. **AI analysis** (opt-in, needs an Anthropic API key): specialist prompts, one per attack domain, each read a
   slice of a deterministic fact pack and propose findings. Further passes look for cross-domain risks, build
   attack chains and challenge the serious findings. Claims that cite an entity not in the collected data are
   rejected. Tenant names and ids are replaced with tokens before anything is sent
   (`PH_AI_PSEUDONYMISE=0` turns that off).

Findings from both layers are merged, deduped, and clearly tagged by source (✦ AI-generated vs. ⚙
deterministic) in the report.

## Remediation workflow

This isn't a one-shot report generator — findings can be tracked to closure:

- Mark any finding **New / Acknowledged / In Progress / Resolved / Risk Accepted**, persisted per scan.
- **Action Plan** tab: every open finding consolidated into one prioritised list (Now/Next/Backlog by
  severity), so remediation is one ordered plan instead of triaging findings individually.
- **Scan comparison**: diff two scans to see what got resolved and what's new.
- **Posture trend**: score-over-time sparkline on the Dashboard once you have more than one scan.

## Architecture

```
AzureHound JSON ─▶ ingest ─▶ normalize ─▶ derive ─▶ rules ─▶ score+analytics ─▶ report / API
                  (parse)    (graph)     (abuse     (catalog) (grade, max-impact,
                                          edges)               choke points)
```

The **deterministic engine is the single source of truth.** Scoring, reporting, the API and the AI layer read from it and may not assert facts it does not contain. Every derived edge carries its named primitive and evidence.

| Module | Responsibility |
|--------|----------------|
| `ingest.py` | Format detection (JSON / NDJSON / zip), streaming parse, resilient skip-and-count, `validate` |
| `normalize.py` | Map records into a typed `networkx` graph (nodes + raw relationship edges) |
| `derive.py` | Derive identity attack-path abuse edges (effective roles, AddSecret, app-role / RBAC escalation, KV reach) |
| `rules/` | Identity-graph rules + engine with data-source gating → "not assessed" |
| `arg_rules.py`, `graph_rules.py` | Resource-configuration and tenant-setting rules (live collection) |
| `azure_*.py` | Read-only live collectors |
| `ai.py`, `ai_findings.py` | Optional AI analysis over the fact pack |
| `graph/` | Attack-graph snapshot and queries |
| `store.py`, `auth.py` | Local persistence, accounts, sessions |
| `scoring.py` | Posture score, blast-radius, maximum-impact chain, choke points |
| `report.py` | Self-contained, CSP-friendly HTML report |
| `api.py`, `webapp.py` | FastAPI service with per-route permissions, and the web UI it serves |
| `cli.py` | `scan` / `validate` commands |

## Install

```bash
pip install -r requirements.txt          # networkx, orjson, fastapi, uvicorn, python-multipart
# dev: pytest, httpx
```

## Usage

**CLI**
```bash
python -m posturehound.cli scan collection.json                 # JSON to stdout
python -m posturehound.cli scan collection.json --format html --out report.html
python -m posturehound.cli scan collection.json --min-severity High
python -m posturehound.cli validate collection.json
```
The `scan` command exits non-zero (2) if any Critical finding exists — useful for CI gating.

The web API backs the UI and needs a signed-in session. For automation, use the CLI.

**Library**
```python
from posturehound import assess_file, assess_bytes
result = assess_file("collection.json")     # dict: score, findings, analytics, coverage
```

## Security posture of the tool itself

PostureHound holds a tenant's full privilege map, which is sensitive:

- **Read-only towards Azure.** Live collection only reads. The one integration that writes anywhere is the
  optional Azure DevOps work-item export.
- **Data is stored locally, unencrypted.** Scans, raw collections and AI traces live under `~/.posturehound`
  (`PH_DATA_DIR`). Put that directory on an encrypted disk and restrict access to it.
- **Authenticated.** Every data route needs a signed-in session with the right permission.
- **Input limits.** Uploads are capped (`PH_MAX_UPLOAD_MB`, default 512); malformed input returns a clean `400`.
- **Hardened responses.** Nonce-based CSP, `nosniff`, frame-deny, `no-referrer`, `no-store`, no wildcard CORS,
  and no OpenAPI schema.
- **Localhost by default.** Put your own TLS reverse proxy in front before exposing it to a network.

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Data-model caveat

AzureHound's relationship representation varies by version. The loader field mappings in `normalize.py` are pragmatic and should be **validated against your AzureHound version** before relying on results — see [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) (open question OQ-1). The derivation and detection logic is version-independent; only the thin ingest adapter is version-sensitive.

## License

MIT, see [`LICENSE`](LICENSE). Contributions welcome.
