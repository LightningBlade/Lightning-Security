# Lightning Security ⚡

Lightning Security is an early-stage Windows security project. The current development branch adds a **separate local file-detection engine**; it does not use Microsoft Defender to perform those scans.

## Independent engine currently implemented

- Local file hashing with SHA-256.
- Exact hash matching against a user-managed local JSON signature database.
- Detection of the harmless EICAR antivirus test file (for testing the detection path only).
- On-demand folder scanning.
- Opt-in real-time monitoring of a folder using filesystem change notifications.
- Detection events are reported in the Lightning Security UI. Files are not silently deleted or moved.

### Important: honest capability limits

This is an initial detection-engine foundation, **not a production antivirus**. The repository does not yet ship a maintained malware signature feed, cloud reputation, unpacking, behavioral analysis, exploit protection, ransomware protection, automatic remediation, or a secure automatic quarantine/restore workflow. An empty hash database detects no ordinary malware. EICAR detection only proves the test path works; it does not prove malware protection.

The current real-time monitor watches only the folder the user selects, and it scans files after create/modify events. It is not a kernel minifilter and cannot guarantee interception of every file operation.

**The product does not yet include its own firewall.** The previous read-only Windows Firewall status integration is no longer presented as Lightning Security firewall protection. A true independent Windows firewall requires a separately designed and signed Windows Filtering Platform component/service, carefully tested rules, fail-safe behavior, and a proper installer. This branch does not disable or replace Windows Firewall or Microsoft Defender.

Keep Windows security protections enabled. Do not install this development build as your only security product, and do not test it with real malware.

## Online VirusTotal scanner

The desktop app includes an optional **Scan with VirusTotal** action.

- Requires a personal VirusTotal API key in the `VT_API_KEY` environment variable.
- The app calculates the file's SHA-256 and checks VirusTotal for an existing report first. A hash lookup sends the hash, not the file contents.
- If no report exists, the app asks for explicit permission before uploading the file.
- This build limits uploads to 32 MiB and displays analysis counts and individual engine detections inside the app.
- VirusTotal submissions may be shared with VirusTotal's security partners/community. Do not upload confidential, private, regulated, or sensitive files. A clean result is not proof that a file is safe.
- API access is subject to VirusTotal's terms, quotas, and account permissions. The API key is read from the environment and is not embedded in the executable or sent to GitHub.

### Configure the VirusTotal API key on Windows

1. Create/sign in to a VirusTotal account and obtain an API key from your account profile.
2. Open PowerShell and run:

   ```powershell
   setx VT_API_KEY "PASTE_YOUR_API_KEY_HERE"
   ```

3. Close and reopen Lightning Security so it receives the new environment variable.

Do not paste your API key into chat, source code, screenshots, or GitHub. If the API key is missing or invalid, online scanning displays an error; local scanning remains available.

## Local signature database

The engine looks for:

`%LOCALAPPDATA%\LightningSecurity\signatures.json`

The file format is a JSON object mapping a 64-character SHA-256 digest to a descriptive signature name:

```json
{
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "Example.Test.Signature"
}
```

The example digest above is not a real malware signature. Only add hashes from a trusted, maintained source. The project currently does not download or update signatures automatically.

## Compatibility

Targets Windows 10 and 11. Windows 7/8 are unsupported.

## Build and test

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-build.txt
python -m pytest -q
pyinstaller --noconfirm --clean lightning-security.spec
```

Install Inno Setup 6, then run `iscc installer\LightningSecurity.iss`.

## GitHub Actions

Push to `main` to build an installer artifact. Push a tag such as `v0.3.0` to publish a GitHub Release. The EXE is not code-signed; SmartScreen may warn until a trusted code-signing certificate is configured.

## Roadmap before any replacement claim

1. Maintained and authenticated threat-intelligence/signature update pipeline.
2. Robust scanning for common executable and document formats, with resource limits and parser isolation.
3. User-confirmed quarantine and tested restore/recovery.
4. A Windows service for reliable monitoring, with tamper resistance and safe upgrades.
5. A separately engineered Windows Filtering Platform firewall component and signed driver if required.
6. Independent security review, adversarial testing, false-positive evaluation, and signed production releases.

Until these are complete and independently tested, Lightning Security must be described as experimental security software, not a Defender replacement.
