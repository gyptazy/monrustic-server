# Changelog

## v0.5.0 — 2026-12-23

### Added
* Active & passive checks can co-exist for a host (by @gyptazy)
* The remote server address can optionally be configured for agents (by @formorer)
* Added Docker/Container image support (by @gyptazy)

### Added Checks
* **Forgejo** — compares the installed version against the latest stable release on code.forgejo.org; WARNING on patch update, CRITICAL on minor/major update
* **Matrix Synapse** — parallel health, federation version and client-versions endpoint checks
* **TrueNAS** (5 checks) — alerts, ZFS pool health, ZFS pool capacity, disk temperatures and system update availability via the WebSocket JSON-RPC API
* **Xen Orchestra** (2 checks) — KVM host connectivity and storage repository health/capacity via the XO REST API v0
* **ZSvirt** (5 checks) — KVM host connectivity and memory, virtual machine states, management node heartbeat freshness, L3 network state and cluster state via the ZStack REST API

All checks integrated by @gyptazy.

## v0.4.0 — 2026-12-17

Initial public release.
