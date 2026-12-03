# SOC Workbench v2.0

Local-first Streamlit application, evolved from the supplied SOC Triage Tool, CSV link scanner and synthetic Supabase agent. Intended for a single analyst / lab evaluation. No production system changes are executed.

## Windows setup (PowerShell / VS Code)

Extract the ZIP, open the `soc_workbench` folder in VS Code, then open its terminal. Python 3.11 or 3.12 is recommended.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open http://localhost:8501. Use `python` in place of `py -3.11` if the desired Python is already on PATH. Linux/macOS: `python3 -m venv .venv`, `./.venv/bin/python -m pip install -r requirements.txt`, `./.venv/bin/python -m streamlit run app.py`.

No secrets are required for offline features. To enable optional integrations:

```powershell
Copy-Item .streamlit/secrets.toml.example .streamlit/secrets.toml
```

Fill the applicable values in `.streamlit/secrets.toml` using an approved test account. Never commit that file. Your existing key names are preserved for VirusTotal, AbuseIPDB, OTX and Supabase. Environment variables take precedence. APP_PASSWORD is an optional basic shared password; it is not enterprise authentication. The app binds to loopback by default when launched from this directory.

## Workflow

1. **Overview:** open cases, priority counts, pending validation and assigned owners.
2. **Incident cases:** select impact, choose and justify priority, add ticket reference, assets and findings. Update status, owner, priority and pending action with a mandatory analyst note. Export Markdown or PDF snapshots. Playbooks are advisory and do not execute containment. Priorities are suggested examples, not an approved organizational policy.
3. **IOC workbench:** paste text, upload CSV, or calculate file hashes. CSV intake keeps IDs as text, supports last-processed-ID filtering, deduplicates and preserves source IDs in the extraction export. Invalid or ambiguous checkpoints fail rather than reprocess the full file. Attach indicators to cases. Extraction is heuristic; review results, including any inferred HTTPS scheme for scheme-less paths. No target URL is visited and files are never executed. Optional reputation queries are lookup-only and require explicit permission; results remain in the browser session and can be exported as JSON (not automatically saved to cases). A not-found record is not a clean verdict. VirusTotal calls are spaced by 15.1 seconds per session; shared API quotas are not globally enforced. AbuseIPDB and OTX are independent optional providers.
4. **EVTX forensics:** parse up to 50,000 records per upload, show UTC/PHT, host, provider, channel, event ID, record ID and raw event details. Filter by event ID and literal keyword; export the matching parsed records. The hints are contextual ATT&CK investigation leads, not confirmed mappings. The parser expects the `evtx` package JSON format. Uploaded bytes are temporarily written locally and cleaned up in a finally block. Input limit: 50 MB.
5. **SIEM feed:** manually refresh the latest 100 events from your existing Supabase `endpoint_logs` table. Expected fields: hostname, event_id, timestamp, details. No database migration or continuous streaming is included. Use approved read-only credentials and row-level security.
6. **Shift handover:** export all non-closed cases, current owners, pending actions and last update in Markdown.

The `samples/ioc_intake.csv` file contains fabricated example data only. Try a checkpoint of `0001`.

## Synthetic agent (optional)

By default the agent only prints synthetic events; it never collects real Windows events.

```powershell
.\.venv\Scripts\python.exe agent.py --count 3 --interval 1
```

To send synthetic events to an explicitly authorized **test** Supabase project, copy `.env.example` to `.env`, populate the two keys with limited insert credentials, then run:

```powershell
.\.venv\Scripts\python.exe agent.py --count 3 --interval 1 --send
```

The destination uses your existing endpoint_logs REST schema. Do not mix synthetic records with operational logs. Use separate limited read and insert credentials as appropriate. No service-role keys in a shared app.

## Storage and limitations

Cases, notes and attached indicators persist in `data/soc.sqlite3`. Back up this file securely when the app is stopped. SQLite data is not encrypted by the app; protect it with OS permissions and approved disk encryption. Case notes are normal database records, not tamper-proof audit logs. Analyst names are self-entered. No enterprise SSO, role-based access control, multi-tenant isolation, evidence vault or live EDR/SIEM actions. PDF reports use a basic Latin-1 font (other characters are replaced); use Markdown for full Unicode fidelity. This version intentionally removes automatic redirect following, DNS lookups and automatic urlscan submissions to avoid contacting malicious infrastructure or disclosing private URLs. OTX pulse context is retained, but passive DNS history is not included. Prior free-form consolidated report is replaced with case-based reporting; attach evidence references in case notes and export EVTX/reputation results separately. The provided CSV functionality is integrated into core.py rather than a separate link_scanner module. The original files are not overwritten.

## Tests

From the project directory:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The included automated tests cover offline IOC parsing, CSV checkpoints, time conversion, hashing, priority suggestions, SQLite case workflow, provider-specific event normalization and mocked VirusTotal responses. The application is syntax-checked; end-to-end Streamlit, live API and actual EVTX/PDF workflows require testing in your local environment. No credentials or real incident data are supplied. Dependency ranges are not a tested lockfile.
