//! External authentication realms: LDAP / Active Directory and OpenID Connect.
//!
//! Users of an external realm are created on their first sign-in as `login@realm`
//! and have no local password. Their role comes from group mappings (updated on every
//! sign-in) or from the realm's default role.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ldap3::{ldap_escape, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    auth::{random_token, Role},
    db::{now, Db},
};

pub const SECRET_MASK: &str = "********";
/// Password hash of external users; it never verifies, so they cannot sign in locally.
pub const NO_PASSWORD: &str = "!external";

/// Settings shared by all realm types: who may sign in and which role they get.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Provisioning {
    /// Create users on their first successful sign-in.
    pub auto_create: bool,
    pub default_role: String,
    pub admin_groups: Vec<String>,
    pub editor_groups: Vec<String>,
    pub viewer_groups: Vec<String>,
    /// Deny users who are in none of the groups above.
    pub require_group: bool,
}

impl Default for Provisioning {
    fn default() -> Self {
        Self {
            auto_create: true,
            default_role: "viewer".into(),
            admin_groups: Vec::new(),
            editor_groups: Vec::new(),
            viewer_groups: Vec::new(),
            require_group: false,
        }
    }
}

impl Provisioning {
    fn has_mapping(&self) -> bool {
        !(self.admin_groups.is_empty() && self.editor_groups.is_empty() && self.viewer_groups.is_empty())
    }

    /// Role from the user's groups; `None` when no mapping matches.
    /// Groups match case-insensitively by full DN or by name (first RDN value).
    pub fn role_for(&self, groups: &[String]) -> Option<Role> {
        let have: Vec<String> = groups.iter().map(|g| g.trim().to_lowercase()).collect();
        let matches = |list: &[String]| list.iter().any(|g| have.contains(&g.trim().to_lowercase()));
        if matches(&self.admin_groups) {
            Some(Role::Admin)
        } else if matches(&self.editor_groups) {
            Some(Role::Editor)
        } else if matches(&self.viewer_groups) {
            Some(Role::Viewer)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LdapConfig {
    /// ldap://host:389 or ldaps://host:636
    pub url: String,
    pub starttls: bool,
    pub verify_tls: bool,
    /// Service account used to look users up; empty for an anonymous search.
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    /// `{username}` is replaced with the escaped login name.
    pub user_filter: String,
    pub display_name_attribute: String,
    pub email_attribute: String,
    /// Attribute on the user listing its groups (Active Directory and most OpenLDAP setups).
    pub group_attribute: String,
    /// Alternatively search groups: `{dn}` / `{username}` are replaced.
    pub group_base_dn: String,
    pub group_filter: String,
    pub timeout_s: u64,
    #[serde(flatten)]
    pub provisioning: Provisioning,
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            starttls: false,
            verify_tls: true,
            bind_dn: String::new(),
            bind_password: String::new(),
            base_dn: String::new(),
            user_filter: "(&(objectClass=person)(uid={username}))".into(),
            display_name_attribute: "displayName".into(),
            email_attribute: "mail".into(),
            group_attribute: "memberOf".into(),
            group_base_dn: String::new(),
            group_filter: String::new(),
            timeout_s: 10,
            provisioning: Provisioning::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcConfig {
    /// Issuer URL; `/.well-known/openid-configuration` is appended for discovery.
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub username_claim: String,
    pub email_claim: String,
    pub name_claim: String,
    pub groups_claim: String,
    /// Callback URL registered at the provider; empty derives it from the request.
    pub redirect_url: String,
    #[serde(flatten)]
    pub provisioning: Provisioning,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: "openid profile email".into(),
            username_claim: "preferred_username".into(),
            email_claim: "email".into(),
            name_claim: "name".into(),
            groups_claim: "groups".into(),
            redirect_url: String::new(),
            provisioning: Provisioning::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "config", rename_all = "lowercase")]
pub enum RealmKind {
    Ldap(LdapConfig),
    Oidc(OidcConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Realm {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    #[serde(flatten)]
    pub kind: RealmKind,
}

impl Realm {
    pub fn type_name(&self) -> &'static str {
        match self.kind {
            RealmKind::Ldap(_) => "ldap",
            RealmKind::Oidc(_) => "oidc",
        }
    }

    pub fn provisioning(&self) -> &Provisioning {
        match &self.kind {
            RealmKind::Ldap(c) => &c.provisioning,
            RealmKind::Oidc(c) => &c.provisioning,
        }
    }

    /// Copy without secrets, for the API.
    pub fn masked(&self) -> Realm {
        let mut r = self.clone();
        match &mut r.kind {
            RealmKind::Ldap(c) if !c.bind_password.is_empty() => c.bind_password = SECRET_MASK.into(),
            RealmKind::Oidc(c) if !c.client_secret.is_empty() => c.client_secret = SECRET_MASK.into(),
            _ => {}
        }
        r
    }

    /// Keeps stored secrets when the client sent them back masked.
    pub fn restore_secrets(&mut self, stored: &Realm) {
        match (&mut self.kind, &stored.kind) {
            (RealmKind::Ldap(n), RealmKind::Ldap(o)) if n.bind_password == SECRET_MASK => n.bind_password = o.bind_password.clone(),
            (RealmKind::Oidc(n), RealmKind::Oidc(o)) if n.client_secret == SECRET_MASK => n.client_secret = o.client_secret.clone(),
            _ => {}
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let valid_id = !self.id.is_empty()
            && self.id.len() <= 32
            && self.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !self.id.starts_with('-');
        if !valid_id {
            return Err("the realm ID may only contain lowercase letters, digits and '-' (max. 32)".into());
        }
        if self.id == "local" {
            return Err("'local' is reserved for the internal user database".into());
        }
        if self.name.trim().is_empty() || self.name.len() > 64 {
            return Err("the realm needs a name (max. 64 characters)".into());
        }
        let p = self.provisioning();
        if Role::parse(&p.default_role).is_none() {
            return Err("the default role must be viewer, editor or admin".into());
        }
        if p.require_group && !p.has_mapping() {
            return Err("'only members of mapped groups' needs at least one group mapping".into());
        }
        match &self.kind {
            RealmKind::Ldap(c) => {
                if !(c.url.starts_with("ldap://") || c.url.starts_with("ldaps://")) {
                    return Err("the server URL must start with ldap:// or ldaps://".into());
                }
                if c.url.starts_with("ldaps://") && c.starttls {
                    return Err("use either ldaps:// or StartTLS, not both".into());
                }
                if c.base_dn.trim().is_empty() {
                    return Err("the base DN is required".into());
                }
                if !c.user_filter.contains("{username}") {
                    return Err("the user filter must contain {username}".into());
                }
                if !c.group_filter.is_empty() && c.group_base_dn.trim().is_empty() {
                    return Err("a group filter needs a group base DN".into());
                }
            }
            RealmKind::Oidc(c) => {
                if !(c.issuer_url.starts_with("https://") || c.issuer_url.starts_with("http://")) {
                    return Err("the issuer URL must start with https://".into());
                }
                if c.client_id.trim().is_empty() {
                    return Err("the client ID is required".into());
                }
                if !c.scopes.split_whitespace().any(|s| s == "openid") {
                    return Err("the scopes must include 'openid'".into());
                }
            }
        }
        Ok(())
    }
}

/* ---------------------------------------------------------------------------
 * Storage
 * ------------------------------------------------------------------------- */

pub fn list(db: &Db) -> Result<Vec<Realm>> {
    let conn = db.conn();
    let mut stmt = conn.prepare("SELECT id, name, enabled, type, config FROM auth_realms ORDER BY name COLLATE NOCASE")?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, name, enabled, kind, config) = row?;
        let kind: RealmKind = serde_json::from_value(json!({ "type": kind, "config": serde_json::from_str::<Value>(&config)? }))
            .with_context(|| format!("realm '{id}' has an invalid configuration"))?;
        out.push(Realm { id, name, enabled, kind });
    }
    Ok(out)
}

pub fn get(db: &Db, id: &str) -> Result<Option<Realm>> {
    Ok(list(db)?.into_iter().find(|r| r.id == id))
}

pub fn save(db: &Db, realm: &Realm, create: bool) -> Result<bool> {
    let v = serde_json::to_value(&realm.kind)?;
    let config = serde_json::to_string(&v["config"])?;
    let conn = db.conn();
    let n = if create {
        conn.execute(
            "INSERT INTO auth_realms (id, name, enabled, type, config, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![realm.id, realm.name.trim(), realm.enabled, realm.type_name(), config, now()],
        )?
    } else {
        conn.execute(
            "UPDATE auth_realms SET name = ?2, enabled = ?3, type = ?4, config = ?5 WHERE id = ?1",
            params![realm.id, realm.name.trim(), realm.enabled, realm.type_name(), config],
        )?
    };
    Ok(n > 0)
}

/* ---------------------------------------------------------------------------
 * Users of external realms
 * ------------------------------------------------------------------------- */

/// What a realm tells us about a successfully authenticated user.
#[derive(Debug, Default, Serialize)]
pub struct ExternalUser {
    /// Stable identifier within the realm (LDAP: login name, OIDC: `sub`).
    pub external_id: String,
    pub login: String,
    pub display_name: String,
    pub email: String,
    pub groups: Vec<String>,
}

/// Turns a login name into the local part of a Monrustic username.
fn sanitize_login(login: &str) -> String {
    login
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .take(48)
        .collect()
}

/// Finds or creates the local account of an external user and updates it; returns the user id.
pub fn provision(db: &Db, realm: &Realm, ext: &ExternalUser) -> Result<i64> {
    let p = realm.provisioning();
    let mapped = p.role_for(&ext.groups);
    if p.require_group && mapped.is_none() {
        bail!("you are not a member of a group that may sign in to Monrustic");
    }
    let conn = db.conn();
    let existing: Option<(i64, bool)> = conn
        .query_row(
            "SELECT id, enabled FROM users WHERE realm = ?1 AND external_id = ?2",
            params![realm.id, ext.external_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let email = crate::api::users::validate_email(&ext.email).unwrap_or_default();
    match existing {
        Some((_, false)) => bail!("your account is disabled"),
        Some((id, true)) => {
            conn.execute(
                "UPDATE users SET display_name = ?1, email = CASE WHEN ?2 = '' THEN email ELSE ?2 END WHERE id = ?3",
                params![ext.display_name.trim(), email, id],
            )?;
            // Group mappings are the source of truth for the role when configured.
            if p.has_mapping() {
                let role = mapped.unwrap_or_else(|| Role::parse(&p.default_role).unwrap_or(Role::Viewer));
                conn.execute("UPDATE users SET role = ?1 WHERE id = ?2", params![role.as_str(), id])?;
            }
            Ok(id)
        }
        None => {
            if !p.auto_create {
                bail!("there is no Monrustic account for you yet; ask an administrator to allow automatic account creation");
            }
            let login = sanitize_login(&ext.login);
            if login.is_empty() {
                bail!("the realm did not provide a usable login name");
            }
            let username = format!("{login}@{}", realm.id);
            let role = mapped.unwrap_or_else(|| Role::parse(&p.default_role).unwrap_or(Role::Viewer));
            conn.execute(
                "INSERT INTO users (username, display_name, email, password_hash, role, enabled, created_at, realm, external_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8)",
                params![username, ext.display_name.trim(), email, NO_PASSWORD, role.as_str(), now(), realm.id, ext.external_id],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
                    anyhow!("the username '{username}' is already taken by another account")
                }
                e => e.into(),
            })?;
            tracing::info!("created user '{username}' from realm '{}' with role {}", realm.id, role.as_str());
            Ok(conn.last_insert_rowid())
        }
    }
}

/* ---------------------------------------------------------------------------
 * LDAP / Active Directory
 * ------------------------------------------------------------------------- */

/// Result of an LDAP sign-in or test.
#[derive(Debug, Default, Serialize)]
pub struct LdapLookup {
    pub dn: String,
    pub user: ExternalUser,
}

async fn ldap_connect(c: &LdapConfig) -> Result<ldap3::Ldap> {
    let settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(c.timeout_s.clamp(1, 60)))
        .set_starttls(c.starttls)
        .set_no_tls_verify(!c.verify_tls);
    let (conn, ldap) = LdapConnAsync::with_settings(settings, &c.url).await.with_context(|| format!("connecting to {}", c.url))?;
    ldap3::drive!(conn);
    Ok(ldap)
}

fn first_attr(entry: &SearchEntry, name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first().cloned())
        .unwrap_or_default()
}

/// The name of a group from its DN: the value of the first RDN, e.g. "Admins" for
/// "CN=Admins,OU=Groups,DC=example,DC=com" or "scientists" for "ou=scientists,dc=example,dc=com".
fn dn_name(dn: &str) -> Option<String> {
    let first = dn.split(',').next()?.trim();
    let (_, v) = first.split_once('=')?;
    let v = v.trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// Looks the user up and verifies the password by binding as the user.
/// Without a password only the lookup is done (used by the test button).
pub async fn ldap_authenticate(c: &LdapConfig, login: &str, password: Option<&str>) -> Result<LdapLookup> {
    let login = login.trim();
    if login.is_empty() {
        bail!("username is required");
    }
    // Many servers treat a bind with an empty password as a successful anonymous bind.
    if password.is_some_and(|p| p.is_empty()) {
        bail!("invalid username or password");
    }
    let timeout = Duration::from_secs(c.timeout_s.clamp(1, 60));
    let mut ldap = ldap_connect(c).await?;
    ldap.with_timeout(timeout);
    if !c.bind_dn.is_empty() {
        ldap.simple_bind(&c.bind_dn, &c.bind_password)
            .await
            .context("service account bind")?
            .success()
            .map_err(|e| anyhow!("service account bind failed: {e}"))?;
    }
    let filter = c.user_filter.replace("{username}", &ldap_escape(login));
    let mut attrs = vec![c.display_name_attribute.as_str(), c.email_attribute.as_str(), "cn"];
    if !c.group_attribute.is_empty() {
        attrs.push(c.group_attribute.as_str());
    }
    attrs.retain(|a| !a.is_empty());
    ldap.with_timeout(timeout);
    let (entries, _) = ldap
        .search(&c.base_dn, Scope::Subtree, &filter, attrs)
        .await
        .context("searching the user")?
        .success()
        .map_err(|e| anyhow!("searching the user failed: {e}"))?;
    let entries: Vec<SearchEntry> = entries.into_iter().map(SearchEntry::construct).collect();
    let entry = match entries.len() {
        0 => bail!("invalid username or password"),
        1 => entries.into_iter().next().expect("one entry"),
        n => bail!("the user filter matches {n} entries; make it unique"),
    };

    let mut groups: Vec<String> = Vec::new();
    if !c.group_attribute.is_empty() {
        if let Some((_, values)) = entry.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(&c.group_attribute)) {
            for dn in values {
                groups.push(dn.clone());
                groups.extend(dn_name(dn));
            }
        }
    }
    if !c.group_filter.is_empty() {
        let filter = c.group_filter.replace("{dn}", &ldap_escape(&entry.dn)).replace("{username}", &ldap_escape(login));
        ldap.with_timeout(timeout);
        let (found, _) = ldap
            .search(&c.group_base_dn, Scope::Subtree, &filter, vec!["1.1"])
            .await
            .context("searching groups")?
            .success()
            .map_err(|e| anyhow!("searching groups failed: {e}"))?;
        for g in found.into_iter().map(SearchEntry::construct) {
            groups.extend(dn_name(&g.dn));
            groups.push(g.dn);
        }
    }

    if let Some(password) = password {
        ldap.with_timeout(timeout);
        let bind = ldap.simple_bind(&entry.dn, password).await.context("user bind")?;
        if bind.rc != 0 {
            bail!("invalid username or password");
        }
    }
    let _ = ldap.unbind().await;

    let display = first_attr(&entry, &c.display_name_attribute);
    let user = ExternalUser {
        external_id: login.to_lowercase(),
        login: login.to_string(),
        display_name: if display.is_empty() { first_attr(&entry, "cn") } else { display },
        email: first_attr(&entry, &c.email_attribute),
        groups,
    };
    Ok(LdapLookup { dn: entry.dn, user })
}

/* ---------------------------------------------------------------------------
 * OpenID Connect
 * ------------------------------------------------------------------------- */

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
}

struct Pending {
    realm: String,
    nonce: String,
    verifier: String,
    redirect_uri: String,
    created: Instant,
}

const PENDING_TTL: Duration = Duration::from_secs(600);
const CACHE_TTL: Duration = Duration::from_secs(3600);

static PENDING: Mutex<Option<HashMap<String, Pending>>> = Mutex::new(None);
static DISCOVERY: Mutex<Option<HashMap<String, (Instant, Discovery)>>> = Mutex::new(None);
static JWKS: Mutex<Option<HashMap<String, (Instant, jsonwebtoken::jwk::JwkSet)>>> = Mutex::new(None);

fn http() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

async fn get_json<T: serde::de::DeserializeOwned>(url: &str) -> Result<T> {
    let resp = http()?.get(url).send().await.with_context(|| format!("requesting {url}"))?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        bail!("{url} answered HTTP {status}");
    }
    serde_json::from_slice(&body).with_context(|| format!("invalid JSON from {url}"))
}

pub async fn discover(issuer: &str, fresh: bool) -> Result<Discovery> {
    let issuer = issuer.trim_end_matches('/');
    if !fresh {
        let cache = DISCOVERY.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, d)) = cache.as_ref().and_then(|c| c.get(issuer)) {
            if at.elapsed() < CACHE_TTL {
                return Ok(d.clone());
            }
        }
    }
    let d: Discovery = get_json(&format!("{issuer}/.well-known/openid-configuration")).await?;
    if d.issuer.trim_end_matches('/') != issuer {
        bail!("the provider reports issuer '{}', expected '{issuer}'", d.issuer);
    }
    DISCOVERY.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(issuer.to_string(), (Instant::now(), d.clone()));
    Ok(d)
}

async fn jwks(uri: &str, fresh: bool) -> Result<jsonwebtoken::jwk::JwkSet> {
    if !fresh {
        let cache = JWKS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, k)) = cache.as_ref().and_then(|c| c.get(uri)) {
            if at.elapsed() < CACHE_TTL {
                return Ok(k.clone());
            }
        }
    }
    let set: jsonwebtoken::jwk::JwkSet = get_json(uri).await?;
    JWKS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(uri.to_string(), (Instant::now(), set.clone()));
    Ok(set)
}

/// Builds the provider's authorization URL and remembers the request (state, nonce, PKCE).
pub async fn oidc_start(realm: &Realm, redirect_uri: &str) -> Result<String> {
    let RealmKind::Oidc(c) = &realm.kind else { bail!("not an OpenID Connect realm") };
    let d = discover(&c.issuer_url, false).await?;
    let state = random_token(24);
    let nonce = random_token(24);
    let verifier = URL_SAFE_NO_PAD.encode(random_token(32));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let mut url = reqwest::Url::parse(&d.authorization_endpoint).context("invalid authorization endpoint")?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &c.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &c.scopes)
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    let pending = pending.get_or_insert_with(HashMap::new);
    pending.retain(|_, p| p.created.elapsed() < PENDING_TTL);
    if pending.len() >= 1000 {
        bail!("too many sign-ins in progress, try again in a few minutes");
    }
    pending.insert(
        state,
        Pending { realm: realm.id.clone(), nonce, verifier, redirect_uri: redirect_uri.to_string(), created: Instant::now() },
    );
    Ok(url.to_string())
}

fn claim_str(claims: &serde_json::Map<String, Value>, name: &str) -> String {
    match claims.get(name) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn claim_list(claims: &serde_json::Map<String, Value>, name: &str) -> Vec<String> {
    match claims.get(name) {
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        Some(Value::String(s)) => s.split([',', ' ']).filter(|x| !x.is_empty()).map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// Exchanges the code, verifies the ID token and returns the user.
pub async fn oidc_finish(realm: &Realm, state: &str, code: &str) -> Result<ExternalUser> {
    let RealmKind::Oidc(c) = &realm.kind else { bail!("not an OpenID Connect realm") };
    let pending = PENDING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
        .and_then(|p| p.remove(state))
        .filter(|p| p.created.elapsed() < PENDING_TTL && p.realm == realm.id)
        .ok_or_else(|| anyhow!("the sign-in expired or was already used; please try again"))?;
    let d = discover(&c.issuer_url, false).await?;

    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", pending.redirect_uri.as_str()),
        ("client_id", c.client_id.as_str()),
        ("code_verifier", pending.verifier.as_str()),
    ];
    if !c.client_secret.is_empty() {
        form.push(("client_secret", c.client_secret.as_str()));
    }
    let resp = http()?.post(&d.token_endpoint).form(&form).send().await.context("requesting the token")?;
    let status = resp.status();
    let body: Value = serde_json::from_slice(&resp.bytes().await?).unwrap_or(Value::Null);
    if !status.is_success() {
        let err = body["error_description"].as_str().or(body["error"].as_str()).unwrap_or("unknown error");
        bail!("the provider rejected the sign-in: {err}");
    }
    let id_token = body["id_token"].as_str().ok_or_else(|| anyhow!("the provider returned no ID token"))?;

    // Verify the ID token signature and claims.
    let header = jsonwebtoken::decode_header(id_token).context("invalid ID token")?;
    use jsonwebtoken::Algorithm::*;
    if !matches!(header.alg, RS256 | RS384 | RS512 | PS256 | PS384 | PS512 | ES256 | ES384 | EdDSA) {
        bail!("unsupported ID token algorithm {:?}", header.alg);
    }
    let find_key = |set: &jsonwebtoken::jwk::JwkSet| match &header.kid {
        Some(kid) => set.find(kid).cloned(),
        None => set.keys.first().cloned(),
    };
    let jwk = match find_key(&jwks(&d.jwks_uri, false).await?) {
        Some(k) => k,
        // Keys may have been rotated since they were cached.
        None => find_key(&jwks(&d.jwks_uri, true).await?).ok_or_else(|| anyhow!("no matching signing key from the provider"))?,
    };
    let key = jsonwebtoken::DecodingKey::from_jwk(&jwk).context("unusable signing key")?;
    let mut validation = jsonwebtoken::Validation::new(header.alg);
    validation.set_audience(&[&c.client_id]);
    validation.set_issuer(&[d.issuer.as_str(), d.issuer.trim_end_matches('/')]);
    validation.leeway = 60;
    let data = jsonwebtoken::decode::<serde_json::Map<String, Value>>(id_token, &key, &validation).context("the ID token is not valid")?;
    let mut claims = data.claims;
    if claim_str(&claims, "nonce") != pending.nonce {
        bail!("the ID token does not belong to this sign-in (nonce mismatch)");
    }
    let sub = claim_str(&claims, "sub");
    if sub.is_empty() {
        bail!("the ID token has no subject");
    }

    // The userinfo endpoint often carries email and groups that are missing from the ID token.
    if let (Some(url), Some(token)) = (&d.userinfo_endpoint, body["access_token"].as_str()) {
        if let Ok(resp) = http()?.get(url).bearer_auth(token).send().await {
            if let Ok(Value::Object(info)) = resp.json_value().await {
                if claim_str(&info, "sub") == sub {
                    for (k, v) in info {
                        claims.entry(k).or_insert(v);
                    }
                }
            }
        }
    }

    let mut login = claim_str(&claims, &c.username_claim);
    for fallback in ["preferred_username", "email"] {
        if login.is_empty() {
            login = claim_str(&claims, fallback);
        }
    }
    if login.contains('@') && c.username_claim != "email" && claim_str(&claims, &c.username_claim).is_empty() {
        login = login.split('@').next().unwrap_or_default().to_string();
    }
    if login.is_empty() {
        login = sub.clone();
    }
    Ok(ExternalUser {
        external_id: sub,
        login,
        display_name: claim_str(&claims, &c.name_claim),
        email: claim_str(&claims, &c.email_claim),
        groups: claim_list(&claims, &c.groups_claim),
    })
}

/// Small helper so the userinfo call does not need reqwest's `json` feature.
trait JsonValue {
    async fn json_value(self) -> Result<Value>;
}

impl JsonValue for reqwest::Response {
    async fn json_value(self) -> Result<Value> {
        if !self.status().is_success() {
            bail!("HTTP {}", self.status());
        }
        Ok(serde_json::from_slice(&self.bytes().await?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_mapping() {
        let p = Provisioning {
            admin_groups: vec!["CN=Monrustic Admins,OU=Groups,DC=example,DC=com".into()],
            editor_groups: vec!["noc".into()],
            ..Default::default()
        };
        assert_eq!(p.role_for(&["cn=monrustic admins,ou=groups,dc=example,dc=com".into()]), Some(Role::Admin));
        assert_eq!(p.role_for(&["NOC".into(), "staff".into()]), Some(Role::Editor));
        assert_eq!(p.role_for(&["staff".into()]), None);
        assert_eq!(dn_name("CN=Domain Admins,CN=Users,DC=corp,DC=local").as_deref(), Some("Domain Admins"));
        assert_eq!(dn_name("ou=scientists,dc=example,dc=com").as_deref(), Some("scientists"));
        assert_eq!(dn_name("garbage"), None);
    }

    #[test]
    fn logins_become_usernames() {
        assert_eq!(sanitize_login("Jane.Doe"), "Jane.Doe");
        assert_eq!(sanitize_login("CORP\\jdoe"), "CORP_jdoe");
        assert_eq!(sanitize_login("john doe"), "john_doe");
    }

    #[test]
    fn realm_round_trip_and_masking() {
        let r = Realm {
            id: "corp".into(),
            name: "Corp AD".into(),
            enabled: true,
            kind: RealmKind::Ldap(LdapConfig { url: "ldaps://dc".into(), base_dn: "dc=corp".into(), bind_password: "s3cret".into(), ..Default::default() }),
        };
        assert!(r.validate().is_ok());
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["type"], "ldap");
        let masked = r.masked();
        let RealmKind::Ldap(c) = &masked.kind else { panic!() };
        assert_eq!(c.bind_password, SECRET_MASK);
        let mut back: Realm = serde_json::from_value(serde_json::to_value(&masked).unwrap()).unwrap();
        back.restore_secrets(&r);
        let RealmKind::Ldap(c) = &back.kind else { panic!() };
        assert_eq!(c.bind_password, "s3cret");
        let bad = Realm { id: "local".into(), ..r.clone() };
        assert!(bad.validate().is_err());
    }
}
