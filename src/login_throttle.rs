//! Per-IP failed-login counter with a timed lockout window.

use std::{collections::HashMap, net::IpAddr, sync::Mutex, time::Instant};

pub struct LoginThrottle(Mutex<HashMap<IpAddr, (u32, Instant)>>);

impl LoginThrottle {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    /// Returns `true` when the IP has reached `max_attempts` failures and the last
    /// failure was less than `ban_minutes` minutes ago.
    /// Setting `max_attempts` to 0 disables throttling entirely.
    pub fn is_banned(&self, ip: IpAddr, max_attempts: u32, ban_minutes: u32) -> bool {
        if max_attempts == 0 {
            return false;
        }
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&(attempts, last_fail)) = map.get(&ip) {
            if attempts >= max_attempts {
                return last_fail.elapsed().as_secs() < u64::from(ban_minutes) * 60;
            }
        }
        false
    }

    /// Records a failed login attempt for the given IP.
    pub fn record_failure(&self, ip: IpAddr) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_insert((0, Instant::now()));
        entry.0 += 1;
        entry.1 = Instant::now();
    }

    /// Clears the counter for the given IP after a successful login.
    pub fn clear(&self, ip: IpAddr) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&ip);
    }
}
