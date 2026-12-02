# Lightning Security ⚡

Free, open-source Windows security companion. It complements Microsoft Defender and Windows Firewall; it does not replace or disable them.

## Early-access features
- PySide6 desktop dashboard.
- Read-only Microsoft Defender and Windows Firewall status.
- On-demand folder scanning with a user-selected YARA rules file (optional dependency).
- Open Windows Security shortcut.
- Standard Windows uninstaller through Settings > Apps or Control Panel. Normal-mode uninstall; no Safe Mode required.
- GitHub Actions build pipeline for a Windows installer.
- Ed25519 signed-manifest verification foundation (not a production auto-updater).

## Important limits
This is not yet a full antivirus, EDR, ransomware blocker, phishing filter, or firewall manager. Real-time threat prevention, quarantine/restore, automatic remediation, firewall rule editing, scheduled scans, cloud reputation and production auto-updates are not implemented. Keep Microsoft Defender and Windows Firewall enabled. Do not rely on this app as your only security product.

## Compatibility
Targets Windows 10 and 11. It does not claim support for every historical Windows version. Windows 7/8 are unsupported.

## Build
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-build.txt
python -m pytest -q
pyinstaller --noconfirm --clean lightning-security.spec
```
Install Inno Setup 6, then run `iscc installer\LightningSecurity.iss`.

## GitHub Actions
Push to main to build an installer artifact. Push a tag such as `v0.2.0` to publish a GitHub Release. The EXE is not code-signed yet; SmartScreen may warn until a trusted code-signing certificate is configured.

## Uninstall
Use Windows Settings > Apps > Installed apps > Lightning Security > Uninstall, or Control Panel > Programs and Features. Inno Setup's normal uninstaller removes this app's files and shortcuts only. It does not modify Defender, Windows Firewall policies, drivers, system files, or recovery settings. Close the app if Windows reports files in use. No Safe Mode is required.

## Safe update policy
The update module verifies an Ed25519-signed manifest and fails closed without a configured public key. It does not install updates yet. Production updates require signed releases, SHA-256 and Authenticode verification, staged replacement, rollback and privilege separation.
