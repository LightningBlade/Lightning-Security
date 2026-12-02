# Lightning Security Cloud Control

A browser dashboard for opening a secured remote desktop gateway. The panel is intentionally **offline by default**: it does not pretend a Windows VM exists and it does not expose an unauthenticated remote-control API.

## Important hosting limitation

GitHub Actions hosted runners are temporary build machines, not persistent interactive desktops. A successful EXE build does not leave a Windows computer running. See [GitHub's runner documentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-where-workflows-run/choose-the-runner-for-a-job).

A full remote Windows desktop requires a separate Windows VM or an always-on Windows computer that you own or are authorised to administer. The dashboard itself is static and can be hosted free on GitHub Pages. **That does not make the Windows VM free.**

No mainstream, independently verified provider is guaranteed to provide permanent Windows RDP hosting free of charge with no card or verification. Treat free VPS offers as unverified until you check their Windows licensing, renewal, availability, privacy, and account terms.

## Deploy the dashboard

1. Publish the cloud-control folder using GitHub Pages (or another static HTTPS host).
2. Copy config.example.js to config.js.
3. Set gatewayUrl to your own HTTPS Apache Guacamole address, for example https://remote.example.com/.
4. Set a friendly machineName.
5. Commit config.js only if it contains the public gateway URL and display name. Never put credentials, passwords, tokens, or private keys in it.

## Remote desktop gateway

[Apache Guacamole](https://guacamole.apache.org/) is a free, open-source, browser-based gateway supporting RDP, VNC, and SSH. It requires server-side components (the web application, guacd, and a supported authentication/database configuration). Follow the [official manual](https://guacamole.apache.org/doc/gug/).

Configure Guacamole to connect only to your own Windows host. Use:
- HTTPS with a valid TLS certificate.
- Strong unique passwords and MFA through a supported authentication extension or identity provider.
- Firewall rules that keep RDP (TCP 3389) private to the gateway/network.
- Current Windows updates and account lockout protections.
- No shared, leaked, or default credentials.

Do not expose RDP directly to the public internet. Do not use GitHub Actions runners as a permanent desktop or attempt to keep an ephemeral runner alive through tunnels.

## Current implementation scope

- Responsive static dashboard.
- Gateway URL configuration.
- Opens the configured gateway in a new tab.
- Clearly reports whether a gateway URL is configured.
- Does not claim to verify that the Windows machine is online.
- Does not yet provision, start, stop, or bill a cloud VM.
- Does not store or transmit desktop credentials.

## Free hosting

The dashboard can be hosted as a static GitHub Pages site. A separate VM and remote desktop gateway still need hosting. A genuinely free, persistent Windows VM with no card is not guaranteed. If you have no eligible cloud VM, use an authorised Windows PC you already control as the remote host, with a secure gateway deployment on a trusted server.

## Local preview

Open index.html in a browser. The dashboard will show Gateway not configured until config.js is created and contains a valid HTTPS URL.
