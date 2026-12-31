# Monrustic - Because easy monitoring is fantastic!
## Monrustic Server & Webfrontend
<img align="left" src="https://i.ibb.co/Vcn48x8Q/monrustic.png"/>

<br clear="left">

<p float="center">
  <img src="https://img.shields.io/github/license/gyptazy/monrustic-server"/>
  <img src="https://img.shields.io/github/contributors/gyptazy/monrustic-server"/>
  <img src="https://img.shields.io/github/last-commit/gyptazy/monrustic-server/main"/>
  <img src="https://img.shields.io/github/issues-raw/gyptazy/monrustic-server"/>
  <img src="https://img.shields.io/github/issues-pr/gyptazy/monrustic-server"/>
</p>

Monrustic Server is a lightweight (less than 10 MB), self-hosted monitoring server written in Rust that keeps track of your hosts and services from one central place. Small Monrustic agents on Linux, FreeBSD and Windows systems report CPU, memory, swap, disk, load, uptime and pending package updates, plus the results of your own plugin scripts. Agents connect to the server over a connection that is authenticated and encrypted with the Noise protocol, so nothing travels in plain text. A built-in web interface with light and dark themes lets you add agents, review the state of all your systems at a glance and see when a new release is out. You can find more at https://monrustic.net.

## TOC
- [Features](#features)
- [Quick Start (on Debian)](#quick-start-on-debian)
- [Installation](#installation)
  - [Debian Repository](#debian-repository)
  - [Debian Package](#debian-package)
  - [RedHat Package](#redhat-package)
  - [Manual Installation](#manual-installation)
  - [Container Image](#container-image)
  - [From Source](#from-source)
  - [Package Contents](#package-contents)
- [Configuration](#configuration)
  - [Database](#database)
- [Ports & Firewalling](#ports--firewalling)
- [REST API](#rest-api)
- [Automation / Ansible](#automation--ansible)
- [Documentation](#documentation)
- [License](#license)
- [Community & Support](#community--support)
- [Author](#author)

## Features
* **Lightweight**: a single Rust binary of less than 20 MB, with the web interface built in and SQLite as its database
* **Network checks** without any agent:
  * ICMPv4 and ICMPv6 (ping)
  * HTTP and HTTPS: status code, content and response time
  * SSL/TLS certificate lifetime
  * DNS server answers and DNS zone consistency (SOA serial on all nameservers)
  * NTP: stratum, clock offset and delay
  * SSH banner (or, inverted, that SSH is *not* reachable)
  * SMTP, IMAP and POP3, including STARTTLS and optional logins
  * MySQL/MariaDB and PostgreSQL: handshake, or login, version and an optional query
  * Proxmox VE: cluster quorum, node availability and HA maintenance mode
  * Proxmox Backup Server: datastore usage and failed backup tasks
* **Script plugins**: add your own check types with a short YAML file; they appear in the web interface without recompiling
* **Monrustic agents** for Linux, FreeBSD and Windows:
  * Built-in checks for CPU, memory, swap, disk, load, uptime and pending package updates (apt, yum/dnf, pkg, Windows Update)
  * Custom plugins with Nagios-compatible output, including performance data
  * Authenticated and encrypted connections with the Noise protocol (Curve25519, ChaCha20-Poly1305, BLAKE2s), the building blocks WireGuard uses
* **Alerting** by email (local sendmail or an SMTP relay) and webhooks (Slack, Discord, Microsoft Teams or generic), including recovery notifications
* **Problem handling** with acknowledgements and scheduled downtimes
* **Users and roles**: viewer, editor and admin, also through user groups
* **External sign-in** with LDAP / Active Directory and OpenID Connect, with roles from group mappings
* **Web interface** with dashboard, result history, light and dark themes and profile pictures (uploaded or via Gravatar)
* **REST API** for automation
* **Update check** that shows when a new release is available
* **Packages** for Debian/Ubuntu and RHEL-based systems

## Quick Start (on Debian)
The Monrustic server can be installed in less than 5 minutes on an already running Debian system by running the following commands.

```
wget https://github.com/gyptazy/monrustic-server/releases/download/v0.4.0/monrustic-server_0.4.0-1_amd64.deb
apt-get -y install ./monrustic-server_0.4.0-1_amd64.deb
journalctl -u monrustic-server | grep "default admin"
```

The Monrustic server instance automatically gets enabled and started by the related systemd unit. Operators can simply login to the interface after installing the package.

> [!CAUTION]
> Use Monrustic server behind a reverse-proxy for SSL/TLS encryption and change your password immediately after the first login!

```
URL       http://<IP>:8080
Username: admin
Password: <printed to the server log on first start>

Run: journalctl -u monrustic-server | grep "default admin"
```

## Installation
### Debian Repository
The official Monrustic Debian packages are shipped via the [gyptazy.com](https://gyptazy.com) open-source solutions repository. You can add the repository and install the packages by running the following commands:

```
# Add the official gyptazy.com repository
curl https://git.gyptazy.com/api/packages/gyptazy/debian/repository.key -o /etc/apt/keyrings/gyptazy.asc
echo "deb [signed-by=/etc/apt/keyrings/gyptazy.asc] https://packages.gyptazy.com/api/packages/gyptazy/debian trixie main" | sudo tee -a /etc/apt/sources.list.d/gyptazy.list
apt-get update

# Install Monrustic server
apt-get install -y monrustic-server
```

### Debian Package
```sh
wget https://github.com/gyptazy/monrustic-server/releases/download/v<VERSION>/monrustic-server_<VERSION>_amd64.deb
apt-get -y install ./monrustic-server_<VERSION>_amd64.deb
```

### RedHat Package
```sh
wget https://github.com/gyptazy/monrustic-server/releases/download/v<VERSION>/monrustic-server-<VERSION>.x86_64.rpm
dnf install ./monrustic-server-<VERSION>.x86_64.rpm
systemctl enable --now monrustic-server
```

### Manual Installation
When running Monrustic on a system that is not officially supported and packaged, you can perform a manual installation. Therefore, simply grab the generic `monrustic-server-<VERSION>-x86_64-linux.tar.gz` archive and run the following commands:

```sh
wget https://github.com/gyptazy/monrustic-server/releases/download/v<VERSION>/monrustic-server-<VERSION>-x86_64-linux.tar.gz
tar xfvz monrustic-server-<VERSION>-x86_64-linux.tar.gz
cd monrustic-server
useradd --system --home-dir /var/lib/monrustic-server --no-create-home --shell /usr/sbin/nologin monrustic
mkdir -p /opt/monrustic/bin /etc/monrustic/plugins /var/lib/monrustic-server
install -m 0755 target/release/monrustic-server /opt/monrustic/bin/
install -m 0640 -g monrustic config/monrustic.yaml /etc/monrustic/monrustic.yaml
install -m 0644 plugins/tcp_port.yaml /etc/monrustic/plugins/
install -m 0755 plugins/check_tcp.sh /etc/monrustic/plugins/
chown monrustic:monrustic /var/lib/monrustic-server
install -m 0644 deploy/monrustic-server.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now monrustic-server
```

### Container Image
The official Monrustic server container image is available for amd64 and arm64 at the following registry:

```
packages.gyptazy.com/gyptazy/monrustic-server:latest
```

### From Source
```sh
cargo build --release
```

After building, follow the instructions from the manual installation chapter.

### Package Contents
Following files are shipped by the packages Monrustic server:

| Path | Content |
|---|---|
| `/usr/bin/monrustic-server` | the server |
| `/etc/monrustic/monrustic.yaml` | configuration (`root:monrustic`, mode 0640; kept on upgrades) |
| `/etc/monrustic/plugins/` | script plugins |
| `/var/lib/monrustic-server/` | database |
| `/usr/lib/systemd/system/monrustic-server.service` | systemd unit |


## Configuration
### Database
Monrustic defaults to a built-in SQLite database — no additional setup required. For larger deployments or if you prefer a dedicated database server, you can optionally switch to PostgreSQL.

#### PostgreSQL setup
Create the role and database before starting Monrustic:

```sql
CREATE ROLE monrustic WITH LOGIN ENCRYPTED PASSWORD '<PASSWORD>';
CREATE DATABASE monrustic OWNER monrustic;
GRANT ALL PRIVILEGES ON DATABASE monrustic TO monrustic;
GRANT ALL ON SCHEMA public TO monrustic;
ALTER SCHEMA public OWNER TO monrustic;
```

Monrustic automatically initializes the full database schema on first start — no manual table creation needed.

#### Switching to PostgreSQL
**Via the configuration file** — set `engine` and `postgres_url` under the `database` section in `/etc/monrustic/monrustic.yaml` and restart the service:

```yaml
database:
  engine: postgres
  postgres_url: "postgres://monrustic:<PASSWORD>@localhost/monrustic"
```

**Via the web interface** — go to **Settings → Database**, select *PostgreSQL*, enter the connection URL and click *Save & Restart*. Monrustic will verify the connection, initialize the schema and restart automatically.

## Ports & Firewalling
Incoming connections to the Monrustic server:

| Port | Protocol | Direction | Used by | Purpose |
|------|----------|-----------|---------|---------|
| 8080 | TCP (HTTP) | Inbound | Browsers, REST API clients | Web interface and REST API |
| 7071 | TCP (Noise protocol) | Inbound | Monrustic agents | Agent results, authenticated and encrypted |

Both ports listen on IPv4 and IPv6. You can change the web port with `server.listen` in `/etc/monrustic/monrustic.yaml` or under Settings in the web interface, and the agent port with `agents.listen` in the configuration file (restart required). The web interface itself serves plain HTTP. For HTTPS, put it behind a reverse proxy and set `secure_cookies: true`. Monrustic agents only connect out to the server; they don't open any listening port of their own.

The web interface writes the server address into the configurations it generates for agents. By default it uses the host name in your browser and the agent port. If agents reach the server under another name, for example when the web interface is behind a reverse proxy that doesn't forward port 7071, set `agents.address` in the configuration file or *Agent address* under Settings, e.g. `monitoring.example.com:7071`.

Outgoing connections from the Monrustic server (only the ones you use):

| Port | Protocol | Purpose |
|------|----------|---------|
| — | ICMP / ICMPv6 | Ping checks |
| Per check (e.g. 80/443, 22, 25/587, 143/993, 110/995, 3306, 5432) | TCP | Network checks against your hosts |
| 53 | UDP / TCP | DNS and DNS zone checks |
| 123 | UDP | NTP checks |
| 8006 / 8007 | TCP (HTTPS) | Proxmox VE / Proxmox Backup Server checks |
| 25 / 465 / 587 | TCP (SMTP) | Email alerts through an SMTP relay |
| 443 | TCP (HTTPS) | Webhooks (Slack, Discord, Teams), OpenID Connect, update check (api.github.com), Gravatar |
| 389 / 636 | TCP (LDAP / LDAPS) | LDAP / Active Directory sign-in |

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
| `/api/agent-server` | server public key, agent ports and the address agents connect to |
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

## Automation / Ansible
Monrustic ships Ansible modules for common automation tasks in the
[monrustic-misc](https://github.com/gyptazy/monrustic-misc/tree/main/ansible) repository.
Copy the modules into your Ansible library path or the `library/` directory of your playbook.

All modules authenticate with an API token (`mrk_...`) created under **My account → API keys**
and accept `server_url`, `api_token` and `validate_certs` as shared parameters.

| Module | Purpose |
|---|---|
| `monrustic_credentials` | Generate or register agent Curve25519 key pairs |
| `monrustic_agents` | Create, update or remove hosts and their services |
| `monrustic_downtimes` | Acknowledge checks and manage scheduled downtimes |

### Generate agent credentials and template the agent configuration

```yaml
- name: Ensure web01 is registered
  monrustic_agents:
    server_url: http://monitoring.example.com:8080
    api_token: "mrk_exampletoken"
    name: web01
    address: 192.0.2.10
    monitoring: active
    os_type: debian

- name: Generate agent key pair for web01
  monrustic_credentials:
    server_url: http://monitoring.example.com:8080
    api_token: "mrk_exampletoken"
    host_name: web01
    state: present
  register: agent_creds

- name: Write private key to agent host
  ansible.builtin.copy:
    content: "{{ agent_creds.private_key }}"
    dest: /etc/monrustic-agent/agent.key
    mode: "0600"
  delegate_to: web01

- name: Template agent configuration
  ansible.builtin.template:
    src: agent.yaml.j2
    dest: /etc/monrustic-agent/agent.yaml
  vars:
    server_public_key: "{{ agent_creds.server_public_key }}"
    agent_ports: "{{ agent_creds.agent_ports }}"
  delegate_to: web01
```

### Add a new host with an ICMP service

```yaml
- name: Ensure router01 is monitored
  monrustic_agents:
    server_url: http://monitoring.example.com:8080
    api_token: "mrk_exampletoken"
    name: router01
    address: 192.0.2.1
    description: Core router
    monitoring: passive
    os_type: freebsd
    groups:
      - network
    services:
      - name: Ping
        check_type: icmpv4
      - name: Ping IPv6
        check_type: icmpv6
```

## Documentation
More information and details can be found in the official Monrustic docs at: [monrustic.net/docs](https://monrustic.net/docs).

## License
AGPL-3.0, see [LICENSE](LICENSE).

## Community & Support
Have questions, ideas, or need help with Monrustic?  
There are multiple ways to get support and connect with the community.

[Join the Monrustic Discord server](https://discord.gg/p9UxdMnx) for real-time discussions, help, and exchange with other users.

If you found a bug, want to request a feature, or suggest an improvement, please [create](https://github.com/gyptazy/monrustic-server/issues) an issue on GitHub. Your feedback is invaluable in making Monrustic better for everyone!

## Author
* [Florian Paul Azim Hoberg (gyptazy)](https://gyptazy.com/monrustic/)
* [monrustic.net](https://monrustic.net)