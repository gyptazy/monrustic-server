# Monrustic Server

Monrustic is a monitoring system written in Rust. This repository contains the
server: the check scheduler, the REST API and the embedded web interface.

## Features

* Web interface on TCP/8080 (configurable), listening on IPv4 and IPv6
* Internal user database with users, user groups and roles
  (`viewer`, `editor`, `admin`). Default login: **admin / password**. Change it after the first login.
* Profile pictures: users upload their own under *My account*. When Gravatar is allowed under
  *Settings*, users without an upload get their Gravatar; the server fetches it, so browsers never
  contact Gravatar
* Hosts, host groups and services, all managed from the web interface
* Host dependencies (parents) and a **Map** of them showing each host's state and service health.
  A host is UP or DOWN based on its ICMP checks (active hosts: its `AGENT` service; otherwise all of its services), and
  UNREACHABLE when it is down and all of its parents are down or unreachable
* Optional operating system per host (Linux distributions, BSDs, Windows, hypervisors, storage appliances and generic routers, switches and storage), shown with its logo (see [`web/os/SOURCES.md`](web/os/SOURCES.md))
* Two monitoring modes per host:
  * **Passive**: the server polls the host with check plugins
  * **Active**: the Monrustic agent (`monrustic-agent`) on the host
    reports metrics and plugin results (see [Agents](#agents))
* Built-in passive checks, all supporting IPv4 and IPv6:

  | Check             | Description                                                      |
  |-------------------|------------------------------------------------------------------|
  | `icmpv4`/`icmpv6` | Echo requests, RTT and packet loss thresholds                    |
  | `dns`             | Queries the host as DNS server (UDP/TCP, any record type, expected answer) |
  | `ntp`             | SNTP query: stratum, clock offset, delay                         |
  | `web`             | HTTP/HTTPS: status code, content match, response time, virtual hosts |
  | `ssl_certificate` | Remaining certificate lifetime, optional chain/hostname validation |
  | `smtp`            | Greeting, EHLO, STARTTLS or implicit TLS (465)                   |
  | `imap` / `pop3`   | Greeting, STARTTLS/STLS or implicit TLS, optional login          |
  | `mysql`           | Handshake without credentials, or login, version and optional query |
  | `postgresql`      | Startup handshake without credentials, or login, version and optional query |
  | `ssh`             | Banner check; *invert* mode is OK when SSH is **not** reachable  |
  | `dns_zone`        | SOA queried at every NS: authoritative answers and identical serials |
  | `proxmox_ve`      | API (token or user/password): cluster quorum, all nodes online, node not in HA maintenance mode |
  | `proxmox_backup`  | Proxmox Backup Server API: usage of every datastore (75 % / 85 %), failed backup tasks in the last 24 h |

  Secret parameters (passwords, API token secrets) are never returned by the API;
  they are shown masked and kept when a service is edited without changing them.

* Script plugins: custom passive checks without recompiling (see below)
* Check history with charts, status timeline and dashboard
* Settings page (port, listeners, agent access, history retention) and an Updates page with a check against the GitHub releases

## Installation from packages

Every [release](https://github.com/gyptazy/monrustic-server/releases) provides packages for x86_64
and aarch64 and a tarball with the binary. The binaries need glibc 2.28 or newer: Debian 10+,
Ubuntu 20.04+, RHEL / Rocky / AlmaLinux 8+.

```sh
apt install ./monrustic-server_0.2.0-1_amd64.deb       # Debian, Ubuntu: installs and starts the server
dnf install ./monrustic-server-0.2.0-1.x86_64.rpm      # RHEL, Rocky, AlmaLinux, Fedora
systemctl enable --now monrustic-server                # RPM: start it
```

The packages create the user `monrustic` and install:

| Path | Content |
|---|---|
| `/usr/bin/monrustic-server` | the server |
| `/etc/monrustic/monrustic.yaml` | configuration (`root:monrustic`, mode 0640; kept on upgrades) |
| `/etc/monrustic/plugins/` | script plugins |
| `/var/lib/monrustic-server/` | database |
| `/usr/lib/systemd/system/monrustic-server.service` | systemd unit |

Upgrades restart a running server. `apt purge` also removes the database.

## Building

```sh
cargo build --release
```

The web interface (`web/`) is embedded into the binary at compile time. Packages are built with
[cargo-deb](https://github.com/kornelski/cargo-deb) and
[cargo-generate-rpm](https://github.com/cat-in-136/cargo-generate-rpm) (`cargo deb`,
`cargo generate-rpm`); see [`.github/workflows/build.yml`](.github/workflows/build.yml).

### Releases

The GitHub workflow tests and builds every push and pull request. Pushing a tag like `v0.2.0`
builds that version (the version in `Cargo.toml` is set from the tag), installs and starts the
packages on Debian 12/13, Ubuntu 22.04/24.04, Rocky Linux 8/9 and AlmaLinux 10, and uploads the
packages, tarballs and `SHA256SUMS` to the GitHub release of the tag (created if it does not exist
yet):

```sh
git tag v0.2.0 && git push origin v0.2.0
```

## Installation without packages

```sh
useradd --system --home-dir /opt/monrustic --no-create-home --shell /usr/sbin/nologin monrustic
mkdir -p /opt/monrustic/{bin,etc,data,plugins}
install -m 0755 target/release/monrustic-server /opt/monrustic/bin/
install -m 0640 -g monrustic config/monrustic.yaml /opt/monrustic/etc/
install -m 0644 plugins/tcp_port.yaml /opt/monrustic/plugins/
install -m 0755 plugins/check_tcp.sh /opt/monrustic/plugins/
chown -R monrustic:monrustic /opt/monrustic/data
install -m 0644 deploy/monrustic-server.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now monrustic-server
```

The service runs as an unprivileged user with `CAP_NET_RAW` for the ICMP checks.

## Configuration

See [`config/monrustic.yaml`](config/monrustic.yaml). The config file defaults to
`/opt/monrustic/etc/monrustic.yaml`. Use `--config <path>` to load another one.

```yaml
server:
  listen: ["0.0.0.0:8080", "[::]:8080"]
  session_lifetime_hours: 12
  secure_cookies: false
database:
  path: /opt/monrustic/data/monrustic.db
scheduler:
  max_concurrent_checks: 64
  history_retention_days: 14
plugins:
  directory: /opt/monrustic/plugins
agents:
  listen: ["0.0.0.0:7071", "[::]:7071"]
logging:
  level: info
```

### Settings in the web interface

Admins can change the port, the listen addresses, whether agents may connect and how many days of
history to keep under **Configuration → Settings**. Changes apply immediately, without a restart:
new listeners are opened before the old ones are closed, and nothing changes if an address cannot
be bound. Saved settings are stored in the database and override the config file. If the web
interface is no longer reachable, remove them and restart:

```sh
runuser -u monrustic -- /opt/monrustic/bin/monrustic-server --config /opt/monrustic/etc/monrustic.yaml --reset-settings
systemctl restart monrustic-server
```

Installed from a package: `runuser -u monrustic -- monrustic-server --config /etc/monrustic/monrustic.yaml --reset-settings`.

### Alerting

Under **Settings → Alerting** admins choose which state changes trigger alerts and where they go:

* **Email** via the **local sendmail** (default; the binary is set in the config file as
  `alerting.sendmail_path`, not in the web interface) or a **remote SMTP relay** (STARTTLS, TLS or
  plain, optional login). Recipients are a list of addresses, optionally plus every user with an
  email address.
* **Webhooks** for **Slack**, **Discord**, **Microsoft Teams** (adaptive card, works with Teams
  workflow webhooks) and **generic JSON**.

Alerts are sent for service problems (CRITICAL/UNKNOWN, optionally WARNING) and recoveries, and for
hosts going DOWN, UNREACHABLE (off by default) and UP again. While a host is down its services do not
alert, and recoveries are only sent for problems that were alerted. Each channel has a *test* button,
and *Recent alerts* shows every delivery with its error, if any.

The local sendmail needs to write into the mail queue; the provided systemd unit therefore does not
set `NoNewPrivileges` (Postfix uses the setgid `postdrop`) and makes `/var/spool/postfix/maildrop`
and `/var/spool/nullmailer` writable.

### Acknowledgements and downtimes

* **Acknowledge** a service problem or a DOWN/UNREACHABLE host with a comment (editors and admins).
  It is shown with the problem, counts as handled (dashboard, problem counter) and is removed
  automatically when the state changes. Alert channels are informed (can be turned off).
* **Downtimes** pause alerts for a host (including its services) or a single service for a planned
  period, now or in the future. Checks keep running; problems during a downtime count as handled
  and neither they nor their recovery are alerted. All downtimes are listed on the *Downtimes* page.

### Authentication realms (LDAP / Active Directory, OpenID Connect)

Under **Settings → Authentication realms** admins add external sign-in sources. The internal user
database always stays available.

* **LDAP / Active Directory**: the user is looked up with a service account (or anonymously) using the
  user filter, then the password is checked by binding as that user. `ldaps://` and StartTLS are
  supported. Groups come from an attribute on the user (`memberOf`) and/or a group search. Presets for
  Active Directory, OpenLDAP and FreeIPA fill in the filters.
* **OpenID Connect** (Keycloak, Entra ID, Authentik, Google, ...): authorization code flow with PKCE.
  The ID token signature, issuer, audience and nonce are verified. Register
  `https://<monrustic>/api/auth/oidc/<realm-id>/callback` as redirect URL at the provider (the
  realm's *Test* button shows it).

Users are created on their first sign-in as `login@realm` (can be turned off) and have no local
password. Roles come from group mappings (admin/editor/viewer groups, by name or DN; updated at
every sign-in) or the realm's default role; optionally only members of mapped groups may sign in.
Disabling or deleting a realm immediately ends its users' sessions and API keys.

## Agents

Hosts using **active** monitoring are monitored by the Monrustic agent (Linux, BSD, Windows). Agents
connect to TCP port **7071** (`agents.listen` in the config file) and authenticate the way WireGuard
does: with the [Noise protocol framework](https://noiseprotocol.org/)
(`Noise_IK_25519_ChaChaPoly_BLAKE2s`: Curve25519, ChaCha20-Poly1305, BLAKE2s).

* The server creates its own keypair on first start (shown under *Settings → Agents*).
* When a host is created with active monitoring (or switched to it while it has no key), the server
  generates the agent's keypair and the web interface shows a ready agent configuration with the
  server address, the server's public key, the hostname and the agent's private key. The API returns
  the same values as `agent_key` in the response of `POST /api/hosts` / `PUT /api/hosts/{id}`.
  The private key is shown only once; the server stores the public key. **New key pair** on the
  host's page replaces it. Alternatively, generate the keypair on the host
  (`monrustic-agent genkey`) and enter its public key.
* The agent sends its hostname, encrypted, in the first handshake message. The server only answers
  when a host with this name (case insensitive) has the agent's public key; otherwise it closes the
  connection without a reply. Results are accepted only while the host uses active monitoring, is
  enabled and agents are allowed under *Settings*.

Every result the agent reports (built-in checks such as `CPU`, `MEMORY`, `SWAP`, `DISK /`, `LOAD`,
and its plugins by their `PLUGIN_NAME`) becomes a service of the host, created on first sight. Exit
codes map to states like for script plugins; the output is the message, and perfdata becomes metrics.
The `AGENT` service shows the connection: when the agent stops reporting for three intervals, it turns
CRITICAL and all other agent services UNKNOWN.

## Script plugins

Put a YAML definition into the plugin directory and click **Reload plugins** on
the *Check Plugins* page:

```yaml
id: tcp_port
name: TCP Port
description: Checks whether a TCP port accepts connections.
command: check_tcp.sh            # relative to the plugin directory
args: ["{ip}", "{port}", "{timeout}"]
params:
  - { name: port, label: Port, type: number, default: 22, required: true }
  - { name: ip_version, label: IP version, type: select, options: [auto, ipv4, ipv6], default: auto }
```

* Parameter types: `string`, `number`, `bool`, `select`, `password` (masked secret). The web interface renders the form from them.
* Placeholders: `{address}`, `{host}`, `{ip}` (resolved address, honours `ip_version`),
  `{timeout}` and every parameter name.
* Arguments are passed to the program directly, not through a shell.
* Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, everything else UNKNOWN. The first line
  of stdout is the message; Nagios style perfdata after `|` becomes metrics.

## REST API

All endpoints live under `/api`. The web interface uses the session cookie set by `POST /api/login`.
External tools (Ansible, scripts) use an API key created under **My account → API keys**:

```sh
curl -H "Authorization: Bearer mrk_..." http://monrustic.example.com:8080/api/hosts
```

A key acts as its user, limited to the access level chosen for it (read only, read & write or
admin) and never more than the user's own role. Keys can expire, are shown only once and are stored
as a hash. They stop working when revoked or when the user is disabled. Keys cannot change the
password, the profile or API keys.

| Endpoint | Methods |
|---|---|
| `/api/login`, `/api/logout`, `/api/me`, `/api/me/password`, `/api/me/profile` | session and own account |
| `/api/me/api-keys`, `/api/me/api-keys/{id}` | own API keys (web login only) |
| `/api/me/avatar` (PUT image / DELETE), `/api/users/{id}/avatar` | profile pictures |
| `/api/summary` | dashboard data |
| `/api/hosts`, `/api/hosts/{id}`, `/api/os-types` | hosts |
| `/api/hosts/{id}/agent-key` | generate an agent keypair (POST), set the agent's public key (PUT), remove it (DELETE) |
| `/api/agent-server` | server public key and agent ports |
| `/api/hostgroups`, `/api/hostgroups/{id}` | host groups |
| `/api/services`, `/api/services/{id}`, `/api/services/{id}/check`, `/api/services/{id}/history` | services |
| `/api/check-types`, `/api/check-types/reload` | check plugins |
| `/api/users`, `/api/users/{id}`, `/api/usergroups`, `/api/usergroups/{id}` | user management (admin) |
| `/api/settings` | runtime settings (admin) |
| `/api/services/{id}/acknowledge`, `/api/hosts/{id}/acknowledge` | acknowledge (POST with comment) / remove (DELETE) |
| `/api/downtimes`, `/api/downtimes/{id}` | list, schedule, remove downtimes |
| `/api/alerting`, `/api/alerting/test`, `/api/alerting/log` | alerting settings, test messages, delivery log (admin) |
| `/api/realms`, `/api/realms/{id}`, `/api/realms/{id}/test` | authentication realms (admin) |
| `/api/auth/realms`, `/api/auth/oidc/{id}/start`, `/api/auth/oidc/{id}/callback` | login page and OpenID Connect sign-in |
| `/api/about`, `/api/update-check` | version, project information, check for a newer GitHub release |
| `/api/health` | unauthenticated health check |

## License

AGPL-3.0, see [LICENSE](LICENSE).
