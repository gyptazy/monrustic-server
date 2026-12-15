//! Per-IP fixed-window request rate limiter.

use std::{collections::HashMap, net::IpAddr, sync::Mutex, time::Instant};

pub struct RateLimiter(Mutex<HashMap<IpAddr, (u32, Instant)>>);

impl RateLimiter {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    /// Records a request from `ip` and returns `true` when the IP has exceeded `rpm`
    /// requests within the current 60-second window.
    /// Setting `rpm` to 0 disables rate limiting entirely.
    pub fn check_and_record(&self, ip: IpAddr, rpm: u32) -> bool {
        if rpm == 0 {
            return false;
        }
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_insert((0, Instant::now()));
        if entry.1.elapsed().as_secs() >= 60 {
            *entry = (1, Instant::now());
            return false;
        }
        entry.0 += 1;
        entry.0 > rpm
    }
}
