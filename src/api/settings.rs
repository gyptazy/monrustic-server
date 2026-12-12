//! Settings page: version information, update check and project details.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{extract::Query, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use super::ApiResult;
use crate::{auth::CurrentUser, db::now};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const REPOSITORY: &str = "gyptazy/monrustic-server";
const CACHE_FOR: Duration = Duration::from_secs(3600);

pub async fn about(_user: CurrentUser) -> Json<Value> {
    Json(json!({
        "name": "Monrustic",
        "version": VERSION,
        "description": "Infrastructure monitoring with a Rust server and a web interface.",
        "license": "AGPL-3.0",
        "license_name": "GNU Affero General Public License v3.0",
        "license_url": "https://www.gnu.org/licenses/agpl-3.0.html",
        "website": "https://monrustic.com",
        "source": format!("https://github.com/{REPOSITORY}"),
        "releases": format!("https://github.com/{REPOSITORY}/releases"),
        "author": {
            "name": "Florian Paul Azim Hoberg",
            "handle": "@gyptazy",
            "email": "contact@gyptazy.com",
        },
    }))
}

#[derive(Deserialize)]
pub struct UpdateQuery {
    #[serde(default)]
    force: bool,
}

/// Last update check result, so page views do not hit the GitHub rate limit.
static CACHE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);

pub async fn update_check(_user: CurrentUser, Query(q): Query<UpdateQuery>) -> ApiResult<Json<Value>> {
    if !q.force {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, v)) = cache.as_ref().filter(|(at, _)| at.elapsed() < CACHE_FOR) {
            return Ok(Json(v.clone()));
        }
    }
    let result = fetch_latest().await;
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), result.clone()));
    Ok(Json(result))
}

async fn fetch_latest() -> Value {
    let releases = format!("https://github.com/{REPOSITORY}/releases");
    let mut out = json!({
        "current": VERSION,
        "latest": null,
        "update_available": false,
        "url": releases,
        "published_at": null,
        "checked_at": now(),
        "error": null,
    });
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("Monrustic/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            out["error"] = json!(format!("building HTTP client: {e}"));
            return out;
        }
    };
    let resp = client
        .get(format!("https://api.github.com/repos/{REPOSITORY}/releases/latest"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await;
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            out["error"] = json!(format!("cannot reach GitHub: {e}"));
            return out;
        }
    };
    match resp.status().as_u16() {
        200 => {}
        // GitHub answers 404 for private repositories and for repositories without releases.
        404 => {
            out["error"] = json!("No published release found. The repository may be private or has no releases yet.");
            return out;
        }
        403 | 429 => {
            out["error"] = json!("GitHub rate limit reached, try again later.");
            return out;
        }
        code => {
            out["error"] = json!(format!("GitHub answered HTTP {code}"));
            return out;
        }
    }
    let body: Value = match resp.bytes().await.map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
        Ok(v) => v,
        Err(e) => {
            out["error"] = json!(format!("invalid response from GitHub: {e}"));
            return out;
        }
    };
    let Some(tag) = body["tag_name"].as_str() else {
        out["error"] = json!("the latest release has no tag");
        return out;
    };
    out["latest"] = json!(tag.trim_start_matches(['v', 'V']));
    out["update_available"] = json!(is_newer(tag, VERSION));
    if let Some(url) = body["html_url"].as_str() {
        out["url"] = json!(url);
    }
    out["published_at"] = body["published_at"].clone();
    out
}

/// Splits "v1.2.3-rc1" into numeric parts and an optional pre-release suffix.
fn parse_version(v: &str) -> (Vec<u64>, Option<&str>) {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match v.split_once(['-', '+']) {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut nums: Vec<u64> = core.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    nums.resize(3.max(nums.len()), 0);
    (nums, pre)
}

/// True when `candidate` is a newer version than `current`.
fn is_newer(candidate: &str, current: &str) -> bool {
    let (a, a_pre) = parse_version(candidate);
    let (b, b_pre) = parse_version(current);
    match a.cmp(&b) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        // Same numbers: a final release is newer than a pre-release.
        std::cmp::Ordering::Equal => match (a_pre, b_pre) {
            (None, Some(_)) => true,
            (Some(x), Some(y)) => x > y,
            _ => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::is_newer;

    #[test]
    fn version_comparison() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("0.1.10", "0.1.9"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(is_newer("0.2.0", "0.2.0-rc1"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("0.2.0-rc1", "0.2.0"));
    }
}
