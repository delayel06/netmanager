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

## Quick Start

### 1. Setup (Core Passive Mode)
```powershell
.\scripts\setup.ps1
```
To also install the optional **Phase 2 Deep Inspection** dependency (`mitmproxy`):
```powershell
.\scripts\setup.ps1 -WithDeep
```

### 2. Start NetManager
For full **WinDivert 2.2 Passive Mode** (exact PID attribution via `Layer.FLOW`, passive DNS, TLS ClientHello SNI, plaintext HTTP classification, and byte totals), open **PowerShell as Administrator** and run:
```powershell
.\scripts\start.ps1
```
- Your browser will open `http://127.0.0.1:8765/#token=...` (the UI immediately reads the token into memory and strips it from the URL bar).
- If started without Administrator privileges, NetManager automatically drops into clearly badged **Degraded Mode** (`psutil` socket polling + local Windows DNS cache).
- **Gaming / Anti-cheat note:** WinDivert loads `WinDivert64.sys` while running. Run `.\scripts\stop.ps1` before launching kernel anti-cheat games.

### 3. Stop Cleanly
```powershell
.\scripts\stop.ps1
```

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

## Daily Reports & Optional Local Ollama Briefing

- **Deterministic Reports (No AI Required):** Click **Daily Report** in the top bar to preview or export a plain-English **Markdown (`.md`)** or **JSON (`.json`)** digest (saved locally to `data\reports\`).
- **Optional Local Ollama Briefing (Off by Default):**
  1. Enable it under **Controls & Hygiene → Enable Optional Local Ollama Briefing**.
  2. Ensure Ollama is running strictly on loopback (`http://127.0.0.1:11434`) with your chosen local model pulled (e.g., `llama3.2`).
  3. Non-loopback URLs are rejected in code. Only aggregated rollups, domain counts, categories, observed JSON key names, and sensitive-tag counts are sent to Ollama.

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
