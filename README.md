# NetManager

A **100% local, privacy-first outbound traffic aggregator and intelligence dashboard** for Windows.

Instead of forcing you to read raw packets or scroll through noisy HTTP streams, NetManager continuously rolls up outbound traffic into clean, plain-English summaries answering four questions:

1. **Which applications contacted the internet?**
2. **Which domains/endpoints did each app contact, and how often?**
3. **What types of data actually went out?** (Plain-English categories, JSON/form key names only, and masked sensitive-data signals)
4. **What is new, unusual, or sensitive compared to your normal baseline?**

---

## Privacy & Security Architecture

- **100% Local & Offline:** Zero telemetry, zero external API calls, zero cloud dependencies, and zero external CDN links (all JS, CSS, and SVG charts are bundled locally; `tldextract` runs strictly offline with `suffix_list_urls=()`).
- **Loopback-Only Listeners:** FastAPI (`127.0.0.1:8765`) and optional `mitmdump` (`127.0.0.1:8899`) enforce `127.0.0.1` binding in code and refuse `0.0.0.0` or LAN addresses.
- **Localhost Hardening:**
  - Every `/api/*` endpoint requires a **per-session CSPRNG bearer token** (`secrets.token_urlsafe(32)`) verified in constant time.
  - Strict `Host` header allowlist (`127.0.0.1:<port>`) defeats DNS rebinding.
  - Strict `Origin` and `Sec-Fetch-Site` validation plus disabled CORS blocks malicious browser tabs.
  - Restrictive `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'` and `X-Frame-Options: DENY`.
  - Local `data\` directory ACL is tightened to the current Windows user during setup.
- **Rollup-First Storage (SQLite WAL):** Stores 15-minute aggregated rollups, JSON/form **key names only**, and **masked** sensitive-data alerts—never raw packets or raw request bodies.
- **Zero Silent Persistence:** No hidden Windows services, scheduled tasks, or startup registry keys are ever installed.

---

## Quick Start (One-Click Launchers)

- **Start NetManager:** Double-click **`Launch_NetManager.bat`** in the project root.
  - Automatically requests Administrator elevation (single Windows UAC prompt) for full WinDivert Passive Mode, creates `.venv` automatically on first run if needed, starts strictly on `127.0.0.1:8765`, and opens your authenticated browser tab (the session token is immediately stripped from the URL bar).
- **Stop Cleanly:** Double-click **`Stop_NetManager.bat`** (stops NetManager & `mitmdump`, restores Windows proxy settings, removes session token).
- **Full Cleanup / Teardown:** Double-click **`Teardown_NetManager.bat`** (stops everything, restores proxy, removes optional local Root CA, unloads WinDivert).

### PowerShell Commands (Optional)
```powershell
.\scripts\setup.ps1              # Core passive mode
.\scripts\setup.ps1 -WithDeep    # Include optional Phase 2 mitmproxy
.\scripts\start.ps1              # Run from elevated PowerShell
.\scripts\stop.ps1
```
- **Gaming / Anti-cheat note:** WinDivert loads `WinDivert64.sys` while running. Double-click `Stop_NetManager.bat` before launching kernel anti-cheat games.

---

## Deep Inspection Mode (Opt-In)

Passive Mode answers *who*, *where*, *how much*, and *unencrypted payloads* without touching your Windows certificate store.

If you want to inspect encrypted HTTPS JSON schemas, form field names, and sensitive-data leaks (emails, Windows user paths, hardware IDs, JWTs, API keys, cookies):

1. Ensure `mitmproxy` is installed (`.\scripts\setup.ps1 -WithDeep`).
2. Explicitly install NetManager's machine-local Root CA (stored in gitignored `data\ca\`) into **CurrentUser\Root**:
   ```powershell
   .\scripts\install_ca.ps1
   ```
3. In the dashboard, go to **Controls & Hygiene → Enable Deep Mode**.
   - Launches headless `mitmdump` strictly on `127.0.0.1:8899`.
   - Backs up your existing Windows per-user WinINET proxy to `data\runtime\proxy_backup.json` and automatically restores it on toggle-off, exit, `stop.ps1`, or `teardown.ps1`.
   - Edit the **Certificate-Pinning Bypass List** (`data\config\bypass_hosts.txt`) directly in the UI for cert-pinned apps (Windows Update, Steam, Discord media, banking, etc.).
   - All inspection happens **in memory** inside `netmanager\inspector\mitm_addon.py`—raw request/response bodies are discarded immediately after classification.

---

## Daily Reports & Optional Local AI Briefing

- **Deterministic Reports (No AI Required):** Click **Export Report** in the top bar to preview or download a plain-English **Markdown (`.md`)** or **JSON (`.json`)** digest (saved locally to `data\reports\`).
- **Optional Local AI Briefing (Off by Default):**
  1. Go to **Protection & AI → Local AI Briefing**, click **Detect local models**, and pick any installed model from **Ollama (`127.0.0.1:11434`)**, **LM Studio (`127.0.0.1:1234`)**, or **`llama-server` (`127.0.0.1:8080`)**.
  2. To register a local `.gguf` model file into Ollama:
     ```powershell
     .\scripts\import_gguf_to_ollama.ps1 -GgufPath "C:\path\to\model.gguf" -ModelName "qwen3.5-9b"
     ```
  3. Non-loopback URLs are rejected in code. Click **See data sent to AI** on the Summary page to verify that only aggregated counts, categories, and field names are sent locally.

---

## Complete Cleanup & CA Removal

Remove the local Root CA from `CurrentUser\Root` anytime:
```powershell
.\scripts\uninstall_ca.ps1
```

Perform a complete teardown (stops NetManager & `mitmdump`, restores Windows proxy settings, removes local Root CA, unloads WinDivert driver if elevated):
```powershell
.\scripts\teardown.ps1
```

To also permanently delete all local SQLite data, CA keys, reports, and `.venv`:
```powershell
.\scripts\teardown.ps1 -PurgeAll
```

---

## Running Tests
```powershell
.\.venv\Scripts\pytest.exe
```
