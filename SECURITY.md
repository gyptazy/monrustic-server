# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Monrustic Server, please **do not open a public GitHub issue**. Instead, report it privately so we can address it before public disclosure.

**Report via GitHub private advisory:**
[https://github.com/gyptazy/monrustic-server/security/advisories/new](https://github.com/gyptazy/monrustic-server/security/advisories/new)

Alternatively, you can reach the maintainer by email at the address listed on [https://monrustic.net](https://monrustic.net).

Please include in your report:
- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof-of-concept
- Affected versions
- Any suggested mitigations, if you have them

We aim to acknowledge reports within **3 business days** and to provide a fix or mitigation plan within **14 days** for confirmed issues, depending on severity and complexity.

We kindly ask that you give us a reasonable time to address the issue before any public disclosure (coordinated disclosure).

---

## Supported Versions

Only the latest release receives security fixes. We encourage everyone to run the most recent version.

| Version | Supported |
|---------|-----------|
| Latest  | Yes       |
| Older   | No        |

---

## Security Design

### Agent–Server Communication

Agents connect to the server over an encrypted and mutually authenticated channel using the **Noise protocol** (Curve25519 key exchange, ChaCha20-Poly1305 encryption, BLAKE2s hashing) — the same cryptographic building blocks used by WireGuard. Each agent and server holds a static Curve25519 key pair. The server public key is distributed to agents at setup time; unrecognised agents are rejected.

### Authentication

Local user accounts are protected with **Argon2id** password hashing. External authentication is supported via LDAP/Active Directory and OpenID Connect.

Session tokens are signed and time-limited JWTs. Failed login attempts are delayed server-side to slow brute-force attempts.

### Transport Security

The web interface and REST API are designed to run behind a TLS-terminating reverse proxy (nginx, Caddy, Traefik, etc.). Set `secure_cookies: true` in `monrustic.yaml` whenever the web interface is served over HTTPS (this should always be the case in production).

### Principle of Least Privilege

The server process does not require root privileges. The provided systemd unit runs as a dedicated `monrustic` user. Sensitive configuration (private keys, SMTP credentials, LDAP bind passwords) should be stored in a file readable only by that user (`chmod 600`).

### Script Plugins (Server-Side)

Server-side script plugins run as the `monrustic` service user. Only administrators can add or modify plugin definitions. Review any third-party plugin scripts before deploying them.

---

## Hardening Recommendations

- **Run behind a reverse proxy with TLS.** The server does not terminate TLS itself.
- **Set `secure_cookies: true`** in `monrustic.yaml` for HTTPS deployments.
- **Restrict the config file:** `chmod 600 /etc/monrustic/monrustic.yaml` and ensure it is owned by the `monrustic` service user.
- **Firewall the agent listener port** (default: 7071/tcp) to only the IP ranges where agents run. The web/API port (default: 8080/tcp) should not be exposed directly to the internet without TLS.
- **Change the default admin password** immediately after the first login.
- **Keep Monrustic up to date.** Only the latest release receives security fixes.
- **Review plugin scripts** before deploying them, as they execute with the privileges of the service user.
