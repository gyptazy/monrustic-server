//! Acknowledgements and downtimes: problems that are known and handled.

use std::collections::HashMap;

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::db::now;

/// Current acknowledgements and active downtimes, loaded once per request.
#[derive(Default)]
pub struct Handling {
    host_acks: HashMap<i64, Value>,
    service_acks: HashMap<i64, Value>,
    host_downtimes: HashMap<i64, Value>,
    service_downtimes: HashMap<i64, Value>,
}

impl Handling {
    pub fn load(conn: &Connection) -> Result<Self> {
        let mut h = Handling::default();
        let mut stmt = conn.prepare("SELECT host_id, service_id, state, author, comment, created_at FROM acknowledgements")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Option<i64>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                json!({ "state": r.get::<_, String>(2)?, "author": r.get::<_, String>(3)?, "comment": r.get::<_, String>(4)?, "created_at": r.get::<_, i64>(5)? }),
            ))
        })?;
        for row in rows {
            match row? {
                (Some(host), _, v) => h.host_acks.insert(host, v),
                (_, Some(svc), v) => h.service_acks.insert(svc, v),
                _ => None,
            };
        }
        let ts = now();
        let mut stmt = conn.prepare(
            "SELECT id, host_id, service_id, start_ts, end_ts, author, comment FROM downtimes WHERE start_ts <= ?1 AND end_ts > ?1 ORDER BY end_ts DESC",
        )?;
        let rows = stmt.query_map(params![ts], |r| {
            Ok((
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                json!({ "id": r.get::<_, i64>(0)?, "start_ts": r.get::<_, i64>(3)?, "end_ts": r.get::<_, i64>(4)?,
                        "author": r.get::<_, String>(5)?, "comment": r.get::<_, String>(6)? }),
            ))
        })?;
        for row in rows {
            match row? {
                (Some(host), _, v) => h.host_downtimes.insert(host, v),
                (_, Some(svc), v) => h.service_downtimes.insert(svc, v),
                _ => None,
            };
        }
        Ok(h)
    }

    pub fn host_ack(&self, host_id: i64) -> Option<&Value> {
        self.host_acks.get(&host_id)
    }

    pub fn service_ack(&self, service_id: i64) -> Option<&Value> {
        self.service_acks.get(&service_id)
    }

    pub fn host_downtime(&self, host_id: i64) -> Option<&Value> {
        self.host_downtimes.get(&host_id)
    }

    /// The service's own downtime, or its host's (marked with "via": "host").
    pub fn service_downtime(&self, service_id: i64, host_id: i64) -> Option<Value> {
        if let Some(d) = self.service_downtimes.get(&service_id) {
            return Some(d.clone());
        }
        self.host_downtimes.get(&host_id).map(|d| {
            let mut d = d.clone();
            d["via"] = json!("host");
            d
        })
    }
}

pub fn host_in_downtime(conn: &Connection, host_id: i64) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM downtimes WHERE host_id = ?1 AND start_ts <= ?2 AND end_ts > ?2",
        params![host_id, now()],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

pub fn service_in_downtime(conn: &Connection, service_id: i64, host_id: i64) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM downtimes WHERE (service_id = ?1 OR host_id = ?2) AND start_ts <= ?3 AND end_ts > ?3",
        params![service_id, host_id, now()],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

/// Removes acknowledgements whose state no longer matches (recovered or changed problem).
pub fn clear_stale_service_ack(conn: &Connection, service_id: i64, state: &str) -> Result<()> {
    conn.execute("DELETE FROM acknowledgements WHERE service_id = ?1 AND state <> ?2", params![service_id, state])?;
    Ok(())
}

pub fn clear_stale_host_ack(conn: &Connection, host_id: i64, state: &str) -> Result<()> {
    conn.execute("DELETE FROM acknowledgements WHERE host_id = ?1 AND state <> ?2", params![host_id, state])?;
    Ok(())
}
