use std::collections::BTreeMap;

use axum::{
    extract::{Path, State},
    Json,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{require_name, severity, ApiError, ApiResult};
use crate::{
    agents::{self, Keypair},
    auth::{CurrentUser, Role},
    checks::clean_address,
    db::now,
    AppState,
};

#[derive(Deserialize)]
pub struct HostInput {
    name: String,
    address: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_monitoring")]
    monitoring: String,
    #[serde(default)]
    os_type: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    groups: Vec<i64>,
    /// `None` keeps the current parents on update.
    #[serde(default)]
    parents: Option<Vec<i64>>,
}

/// Selectable operating systems: id, display name, and label/colour of the fallback badge
/// used when no logo exists in `web/os/`.
const OS_TYPES: &[(&str, &str, &str, &str)] = &[
    ("linux", "Linux (generic)", "Lx", "#f5c211"),
    ("windows", "Windows", "Wi", "#0078d4"),
    ("debian", "Debian", "Db", "#d70a53"),
    ("ubuntu", "Ubuntu", "Ub", "#e95420"),
    ("redhat", "RedHat", "RH", "#ee0000"),
    ("rocky", "Rocky", "Ro", "#10b981"),
    ("cachyos", "CachyOS", "Ca", "#00ccaa"),
    ("mint", "Mint", "Mi", "#87cf3e"),
    ("fedora", "Fedora", "Fe", "#51a2da"),
    ("omarchy", "Omarchy", "Om", "#7aa2f7"),
    ("arch", "Arch", "Ar", "#1793d1"),
    ("opensuse", "openSUSE", "oS", "#73ba25"),
    ("nixos", "NixOS", "Nx", "#5277c3"),
    ("void", "Void", "Vo", "#478061"),
    ("elementary", "elementary", "el", "#64baff"),
    ("popos", "POP!OS", "Po", "#48b9c7"),
    ("artix", "Artix", "Ax", "#10a0cc"),
    ("tuxedo", "Tuxedo", "Tx", "#e2001a"),
    ("zimaos", "ZimaOS", "Zi", "#2f7bff"),
    ("alpine", "Alpine", "Ap", "#0d597f"),
    ("kali", "Kali", "Ka", "#367bf0"),
    ("tails", "Tails", "Ta", "#56347c"),
    ("alma", "Alma", "Al", "#ffcb2b"),
    ("talos", "Talos", "Tl", "#ff7300"),
    ("proxmox", "Proxmox VE", "PVE", "#e57000"),
    ("esx", "VMware ESX", "ESX", "#607078"),
    ("xcpng", "XCP-ng", "XCP", "#1c86c7"),
    ("freebsd", "FreeBSD", "FB", "#ab2b28"),
    ("openbsd", "OpenBSD", "OB", "#f2ca30"),
    ("netbsd", "NetBSD", "NB", "#f26711"),
    ("dragonflybsd", "DragonflyBSD", "DF", "#5a8fc8"),
    ("truenas", "TrueNAS", "TN", "#0095d5"),
    ("netapp", "NetApp", "NA", "#0067c5"),
    // Generic device types.
    ("router", "Router", "Rt", "#4c8df6"),
    ("switch", "Switch", "Sw", "#22b8cf"),
    ("storage", "Storage", "St", "#f59e0b"),
];

pub async fn os_types(_user: CurrentUser) -> Json<Value> {
    let mut list: Vec<Value> = OS_TYPES
        .iter()
        .map(|(id, name, label, color)| {
            let icon = crate::web::OS_ICONS.iter().any(|(i, _)| i == id).then(|| format!("/assets/os/{id}.png"));
            json!({ "id": id, "name": name, "label": label, "color": color, "icon": icon })
        })
        .collect();
    list.sort_by_key(|o| o["name"].as_str().unwrap_or_default().to_lowercase());
    Json(json!(list))
}

fn default_monitoring() -> String {
    "passive".into()
}

fn default_true() -> bool {
    true
}

/// Accepts IPv4/IPv6 literals (optionally bracketed) and DNS names.
fn validate_address(address: &str) -> ApiResult<String> {
    let a = clean_address(address);
    if a.is_empty() {
        return Err(ApiError::BadRequest("address must not be empty".into()));
    }
    if a.parse::<std::net::IpAddr>().is_ok() {
        return Ok(a.to_string());
    }
    let valid_name = a.len() <= 253
        && a.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !label.starts_with('-')
        });
    if !valid_name {
        return Err(ApiError::BadRequest(format!("'{a}' is neither an IP address nor a valid hostname")));
    }
    Ok(a.to_lowercase())
}

fn validate_host(input: &HostInput) -> ApiResult<(String, String)> {
    let name = require_name("name", &input.name, 128)?;
    let address = validate_address(&input.address)?;
    if !matches!(input.monitoring.as_str(), "active" | "passive") {
        return Err(ApiError::BadRequest("monitoring must be 'active' or 'passive'".into()));
    }
    if !input.os_type.is_empty() && !OS_TYPES.iter().any(|(id, ..)| *id == input.os_type) {
        return Err(ApiError::BadRequest(format!("unknown OS type '{}'", input.os_type)));
    }
    Ok((name, address))
}

fn set_host_groups(conn: &Connection, host_id: i64, groups: &[i64]) -> ApiResult<()> {
    conn.execute("DELETE FROM host_group_members WHERE host_id = ?1", params![host_id])?;
    for g in groups {
        conn.execute(
            "INSERT OR IGNORE INTO host_group_members (group_id, host_id) VALUES (?1, ?2)",
            params![g, host_id],
        )?;
    }
    Ok(())
}

/// Replaces the parents of a host, rejecting unknown hosts and dependency cycles.
fn set_host_parents(conn: &Connection, host_id: i64, parents: &[i64]) -> ApiResult<()> {
    let mut edges: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare("SELECT host_id, parent_id FROM host_parents")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (h, p) = row?;
            edges.entry(h).or_default().push(p);
        }
    }
    for &p in parents {
        if p == host_id {
            return Err(ApiError::BadRequest("a host cannot be its own parent".into()));
        }
        let name: Option<String> = conn
            .query_row("SELECT name FROM hosts WHERE id = ?1", params![p], |r| r.get(0))
            .optional()?;
        let Some(name) = name else {
            return Err(ApiError::BadRequest(format!("parent host {p} does not exist")));
        };
        // Walk up from the new parent: reaching this host again would create a cycle.
        let mut stack = vec![p];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(h) = stack.pop() {
            if h == host_id {
                return Err(ApiError::BadRequest(format!("'{name}' depends on this host and cannot be its parent")));
            }
            if seen.insert(h) {
                stack.extend(edges.get(&h).into_iter().flatten());
            }
        }
    }
    conn.execute("DELETE FROM host_parents WHERE host_id = ?1", params![host_id])?;
    for p in parents {
        conn.execute("INSERT OR IGNORE INTO host_parents (host_id, parent_id) VALUES (?1, ?2)", params![host_id, p])?;
    }
    Ok(())
}

/// Reachability state of every host: UP, DOWN, UNREACHABLE (down behind failed parents) or PENDING.
/// ICMP checks (and the agent connection of active hosts) decide when a host has any; otherwise all
/// of its services do.
/// Current reachability state of every host (used by alerting).
pub(crate) fn all_host_states(conn: &Connection) -> ApiResult<BTreeMap<i64, &'static str>> {
    let mut parents: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    let mut stmt = conn.prepare("SELECT host_id, parent_id FROM host_parents")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
        let (h, p) = row?;
        parents.entry(h).or_default().push(p);
    }
    host_states(conn, &parents)
}

fn host_states(conn: &Connection, parents: &BTreeMap<i64, Vec<i64>>) -> ApiResult<BTreeMap<i64, &'static str>> {
    let mut services: BTreeMap<i64, (Vec<String>, Vec<String>)> = BTreeMap::new();
    let mut stmt = conn.prepare("SELECT host_id, check_type, name, status FROM services WHERE enabled = 1")?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
    })?;
    for row in rows {
        let (h, check, name, status) = row?;
        let e = services.entry(h).or_default();
        if check.starts_with("icmp") || (check == agents::AGENT_CHECK && name == agents::AGENT_SERVICE) {
            e.0.push(status.clone());
        }
        e.1.push(status);
    }
    let mut base: BTreeMap<i64, &'static str> = BTreeMap::new();
    for (h, (ping, all)) in &services {
        let relevant = if ping.is_empty() { all } else { ping };
        let state = if relevant.iter().any(|s| s == "OK" || s == "WARNING") {
            "UP"
        } else if relevant.iter().any(|s| s == "CRITICAL") {
            "DOWN"
        } else {
            "PENDING"
        };
        base.insert(*h, state);
    }
    fn resolve(
        h: i64,
        base: &BTreeMap<i64, &'static str>,
        parents: &BTreeMap<i64, Vec<i64>>,
        memo: &mut BTreeMap<i64, &'static str>,
        depth: usize,
    ) -> &'static str {
        if let Some(s) = memo.get(&h) {
            return s;
        }
        let own = base.get(&h).copied().unwrap_or("PENDING");
        let mut state = own;
        if own == "DOWN" && depth < 64 {
            if let Some(ps) = parents.get(&h).filter(|p| !p.is_empty()) {
                if ps.iter().all(|&p| matches!(resolve(p, base, parents, memo, depth + 1), "DOWN" | "UNREACHABLE")) {
                    state = "UNREACHABLE";
                }
            }
        }
        memo.insert(h, state);
        state
    }
    let mut memo = BTreeMap::new();
    let ids: Vec<i64> = conn
        .prepare("SELECT id FROM hosts")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for h in ids {
        resolve(h, &base, parents, &mut memo, 0);
    }
    Ok(memo)
}

/// Loads hosts (optionally a single one) including aggregated service state and groups.
fn load_hosts(conn: &Connection, only: Option<i64>) -> ApiResult<Vec<Value>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, address, description, monitoring, enabled, agent_public_key, created_at, os_type
         FROM hosts WHERE (?1 IS NULL OR id = ?1) ORDER BY name COLLATE NOCASE",
    )?;
    let hosts: Vec<(i64, Value)> = stmt
        .query_map(params![only], |r| {
            let id: i64 = r.get(0)?;
            Ok((
                id,
                json!({
                    "id": id,
                    "name": r.get::<_, String>(1)?,
                    "address": r.get::<_, String>(2)?,
                    "description": r.get::<_, String>(3)?,
                    "monitoring": r.get::<_, String>(4)?,
                    "enabled": r.get::<_, bool>(5)?,
                    "agent_public_key": r.get::<_, Option<String>>(6)?,
                    "created_at": r.get::<_, i64>(7)?,
                    "os_type": r.get::<_, String>(8)?,
                }),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;

    let mut counts: BTreeMap<i64, BTreeMap<String, i64>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT host_id, status, COUNT(*) FROM services WHERE enabled = 1 AND (?1 IS NULL OR host_id = ?1) GROUP BY host_id, status",
        )?;
        let rows = stmt.query_map(params![only], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
        for row in rows {
            let (h, s, c) = row?;
            counts.entry(h).or_default().insert(s, c);
        }
    }
    let mut groups: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT m.host_id, g.id, g.name FROM host_group_members m JOIN host_groups g ON g.id = m.group_id
             WHERE (?1 IS NULL OR m.host_id = ?1) ORDER BY g.name COLLATE NOCASE",
        )?;
        let rows = stmt.query_map(params![only], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?;
        for row in rows {
            let (h, gid, gname) = row?;
            groups.entry(h).or_default().push(json!({ "id": gid, "name": gname }));
        }
    }

    let mut names: BTreeMap<i64, String> = BTreeMap::new();
    let mut parents: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    let mut children: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare("SELECT id, name FROM hosts")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))? {
            let (id, name) = row?;
            names.insert(id, name);
        }
        let mut stmt = conn.prepare("SELECT host_id, parent_id FROM host_parents")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (h, p) = row?;
            parents.entry(h).or_default().push(p);
            children.entry(p).or_default().push(h);
        }
    }
    let states = host_states(conn, &parents)?;
    let handling = crate::handling::Handling::load(conn)?;
    let refs = |ids: Option<&Vec<i64>>| -> Value {
        let mut list: Vec<(&String, i64)> = ids.into_iter().flatten().filter_map(|i| names.get(i).map(|n| (n, *i))).collect();
        list.sort_by_key(|(n, _)| n.to_lowercase());
        json!(list.into_iter().map(|(n, i)| json!({ "id": i, "name": n })).collect::<Vec<_>>())
    };

    Ok(hosts
        .into_iter()
        .map(|(id, mut v)| {
            let c = counts.remove(&id).unwrap_or_default();
            let total: i64 = c.values().sum();
            let status = c
                .keys()
                .max_by_key(|s| severity(s))
                .cloned()
                .unwrap_or_else(|| "PENDING".into());
            let obj = v.as_object_mut().unwrap();
            obj.insert("status".into(), json!(status));
            obj.insert("service_count".into(), json!(total));
            obj.insert("counts".into(), json!(c));
            obj.insert("groups".into(), json!(groups.remove(&id).unwrap_or_default()));
            obj.insert("host_state".into(), json!(states.get(&id).copied().unwrap_or("PENDING")));
            obj.insert("ack".into(), json!(handling.host_ack(id)));
            obj.insert("downtime".into(), json!(handling.host_downtime(id)));
            obj.insert("parents".into(), refs(parents.get(&id)));
            obj.insert("children".into(), refs(children.get(&id)));
            v
        })
        .collect())
}

pub async fn list_hosts(State(state): State<AppState>, _user: CurrentUser) -> ApiResult<Json<Value>> {
    let conn = state.db.conn();
    Ok(Json(json!(load_hosts(&conn, None)?)))
}

pub async fn get_host(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let mut host = load_hosts(&state.db.conn(), Some(id))?.pop().ok_or(ApiError::NotFound)?;
    host["agent"] = json!(state.agents.session(id));
    Ok(Json(host))
}

pub async fn create_host(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<HostInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let (name, address) = validate_host(&input)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO hosts (name, address, description, monitoring, enabled, created_at, os_type)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![name, address, input.description.trim(), input.monitoring, input.enabled, now(), input.os_type],
    )?;
    let id = tx.last_insert_rowid();
    set_host_groups(&tx, id, &input.groups)?;
    set_host_parents(&tx, id, input.parents.as_deref().unwrap_or_default())?;
    let agent_key = if input.monitoring == "active" { Some(new_agent_key(&state, &tx, id, &name)?) } else { None };
    tx.commit()?;
    tracing::info!("user '{}' created host '{name}' ({address}, {})", user.username, input.monitoring);
    let mut host = load_hosts(&conn, Some(id))?.pop().ok_or(ApiError::NotFound)?;
    host["agent_key"] = json!(agent_key);
    Ok(Json(host))
}

pub async fn update_host(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(input): Json<HostInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let (name, address) = validate_host(&input)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    let previous: Option<(String, Option<String>)> = tx
        .query_row("SELECT monitoring, agent_public_key FROM hosts WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((previous, previous_key)) = previous else { return Err(ApiError::NotFound) };
    let changed = tx.execute(
        "UPDATE hosts SET name = ?1, address = ?2, description = ?3, monitoring = ?4, enabled = ?5, os_type = ?6 WHERE id = ?7",
        params![name, address, input.description.trim(), input.monitoring, input.enabled, input.os_type, id],
    )?;
    if changed == 0 {
        return Err(ApiError::NotFound);
    }
    set_host_groups(&tx, id, &input.groups)?;
    if let Some(parents) = &input.parents {
        set_host_parents(&tx, id, parents)?;
    }
    // Re-run checks soon so changes (e.g. a new address) are reflected quickly.
    tx.execute("UPDATE services SET next_check = ?1 WHERE host_id = ?2", params![now(), id])?;
    // Results of the passive checks do not apply to the agent.
    if input.monitoring == "active" && previous == "passive" {
        tx.execute(
            "UPDATE services SET status = 'PENDING', message = 'Awaiting agent (active monitoring)' WHERE host_id = ?1 AND check_type = 'agent'",
            params![id],
        )?;
    }
    // An active host needs an agent key; create one when it has none yet.
    let agent_key = if input.monitoring == "active" && previous_key.is_none() {
        Some(new_agent_key(&state, &tx, id, &name)?)
    } else {
        None
    };
    tx.commit()?;
    let mut host = load_hosts(&conn, Some(id))?.pop().ok_or(ApiError::NotFound)?;
    host["agent_key"] = json!(agent_key);
    Ok(Json(host))
}

pub async fn delete_host(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let n = state.db.conn().execute("DELETE FROM hosts WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    tracing::info!("user '{}' deleted host {id}", user.username);
    Ok(Json(json!({ "ok": true })))
}

fn set_agent_key(state: &AppState, user: &CurrentUser, id: i64, public_key: Option<&str>) -> ApiResult<String> {
    let conn = state.db.conn();
    let name: String = conn
        .query_row("SELECT name FROM hosts WHERE id = ?1", params![id], |r| r.get(0))
        .optional()?
        .ok_or(ApiError::NotFound)?;
    conn.execute("UPDATE hosts SET agent_public_key = ?1 WHERE id = ?2", params![public_key, id])?;
    tracing::info!(
        "user '{}' {} the agent key of host '{name}'",
        user.username,
        if public_key.is_some() { "set" } else { "removed" }
    );
    Ok(name)
}

/// Agent configuration values for a new keypair; the private key is returned only this once.
fn agent_key_response(state: &AppState, hostname: &str, key: &Keypair) -> Value {
    json!({
        "hostname": hostname,
        "private_key": key.private_key,
        "public_key": key.public_key,
        "server": agents::server_info(state),
    })
}

/// Stores a new agent keypair for a host that is being created or switched to active monitoring.
fn new_agent_key(state: &AppState, conn: &Connection, id: i64, hostname: &str) -> ApiResult<Value> {
    let key = Keypair::generate()?;
    conn.execute("UPDATE hosts SET agent_public_key = ?1 WHERE id = ?2", params![key.public_key, id])?;
    Ok(agent_key_response(state, hostname, &key))
}

/// Generates a new keypair for the host's agent. The private key is returned only this once.
pub async fn generate_agent_key(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let key = Keypair::generate()?;
    let hostname = set_agent_key(&state, &user, id, Some(&key.public_key))?;
    Ok(Json(agent_key_response(&state, &hostname, &key)))
}

#[derive(Deserialize)]
pub struct AgentKeyInput {
    public_key: String,
}

/// Uses a public key generated on the agent (`monrustic-agent genkey`).
pub async fn set_agent_public_key(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(input): Json<AgentKeyInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let key = agents::parse_public_key(&input.public_key)
        .ok_or_else(|| ApiError::BadRequest("the public key must be 32 bytes, base64 encoded".into()))?;
    set_agent_key(&state, &user, id, Some(&key))?;
    Ok(Json(json!({ "public_key": key })))
}

pub async fn delete_agent_key(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    set_agent_key(&state, &user, id, None)?;
    Ok(Json(json!({ "ok": true })))
}

/// The server's public key and agent ports, needed in the agent configuration.
pub async fn agent_server(State(state): State<AppState>, _user: CurrentUser) -> Json<Value> {
    Json(agents::server_info(&state))
}

// ---------------------------------------------------------------------------
// Host groups
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct GroupInput {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    hosts: Vec<i64>,
}

fn load_groups(conn: &Connection, only: Option<i64>) -> ApiResult<Vec<Value>> {
    let hosts = load_hosts(conn, None)?;
    let by_id: BTreeMap<i64, &Value> = hosts.iter().map(|h| (h["id"].as_i64().unwrap_or(0), h)).collect();

    let mut stmt = conn.prepare(
        "SELECT id, name, description FROM host_groups WHERE (?1 IS NULL OR id = ?1) ORDER BY name COLLATE NOCASE",
    )?;
    let groups: Vec<(i64, String, String)> =
        stmt.query_map(params![only], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
    let mut mstmt = conn.prepare("SELECT host_id FROM host_group_members WHERE group_id = ?1")?;
    let mut out = Vec::new();
    for (id, name, description) in groups {
        let members: Vec<i64> = mstmt.query_map(params![id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut member_hosts = Vec::new();
        for m in &members {
            if let Some(h) = by_id.get(m) {
                *counts.entry(h["status"].as_str().unwrap_or("PENDING").to_string()).or_default() += 1;
                member_hosts.push(json!({
                    "id": m, "name": h["name"], "address": h["address"], "status": h["status"], "monitoring": h["monitoring"],
                }));
            }
        }
        let status = counts.keys().max_by_key(|s| severity(s)).cloned().unwrap_or_else(|| "PENDING".into());
        out.push(json!({
            "id": id, "name": name, "description": description,
            "hosts": member_hosts, "counts": counts, "status": status,
        }));
    }
    Ok(out)
}

pub async fn list_groups(State(state): State<AppState>, _user: CurrentUser) -> ApiResult<Json<Value>> {
    let conn = state.db.conn();
    Ok(Json(json!(load_groups(&conn, None)?)))
}

pub async fn get_group(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let conn = state.db.conn();
    load_groups(&conn, Some(id))?.pop().map(Json).ok_or(ApiError::NotFound)
}

fn set_group_hosts(conn: &Connection, group_id: i64, hosts: &[i64]) -> ApiResult<()> {
    conn.execute("DELETE FROM host_group_members WHERE group_id = ?1", params![group_id])?;
    for h in hosts {
        conn.execute(
            "INSERT OR IGNORE INTO host_group_members (group_id, host_id) VALUES (?1, ?2)",
            params![group_id, h],
        )?;
    }
    Ok(())
}

pub async fn create_group(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(input): Json<GroupInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let name = require_name("name", &input.name, 128)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO host_groups (name, description) VALUES (?1, ?2)",
        params![name, input.description.trim()],
    )?;
    let id = tx.last_insert_rowid();
    set_group_hosts(&tx, id, &input.hosts)?;
    tx.commit()?;
    load_groups(&conn, Some(id))?.pop().map(Json).ok_or(ApiError::NotFound)
}

pub async fn update_group(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<i64>,
    Json(input): Json<GroupInput>,
) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let name = require_name("name", &input.name, 128)?;
    let mut conn = state.db.conn();
    let tx = conn.transaction()?;
    let n = tx.execute(
        "UPDATE host_groups SET name = ?1, description = ?2 WHERE id = ?3",
        params![name, input.description.trim(), id],
    )?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    set_group_hosts(&tx, id, &input.hosts)?;
    tx.commit()?;
    load_groups(&conn, Some(id))?.pop().map(Json).ok_or(ApiError::NotFound)
}

pub async fn delete_group(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    user.require(Role::Editor)?;
    let n = state.db.conn().execute("DELETE FROM host_groups WHERE id = ?1", params![id])?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Json(json!({ "ok": true })))
}
