# Secure auto-update signing setup

The desktop updater verifies an Ed25519-signed release manifest before downloading or launching an installer. The manifest includes the release version, installer filename, and SHA-256 digest. Unsigned or modified updates are rejected.

## One-time signing key setup (repository owner)

1. Generate a dedicated Ed25519 key pair on a trusted offline machine. Keep the private key secret and backed up securely.
2. Configure the base64-encoded 32-byte private key as a GitHub Actions repository secret named `LIGHTNING_UPDATE_PRIVATE_KEY_B64`.
3. Put the matching base64-encoded 32-byte public key in `PUBLIC_KEY_B64` in `lightning_security/auto_updater.py`.
4. Never commit the private key, add it to the installer, or paste it into issues/chat.
5. Publish a release by pushing a version tag such as `v0.3.0`. The release workflow signs the manifest and attaches both manifest files and the installer.

The public key currently in the source is a placeholder generated for this implementation. **Do not publish a signed release until the repository secret contains the matching private key.** The matching private key has not been configured by this change.

## User experience and limitations

- The app's **Check for updates** button checks the latest GitHub release.
- It validates the manifest signature, downloads the installer, and checks SHA-256 before offering to launch it with Windows elevation.
- Installation is user-confirmed; this first version does not silently install updates or automatically restart the app.
- The app's current version constant must be kept in sync with the installer version for correct update comparisons.
