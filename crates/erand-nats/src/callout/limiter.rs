//! Per-IP and per-`node_id` token buckets plus failure lockout (`ip` and `ip_and_credential` scopes)
//! and per-CIDR overrides.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use serde::Deserialize;
use witan::profile::{sha3_512_concat, CryptoDigest};

use crate::callout::cidr::{Cidr, MAX_CIDR_OVERRIDES};

pub const MAX_IP_BURST: u32 = 10_000;
pub const MAX_IP_PER_MINUTE: u32 = 60_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockoutScope {
    #[default]
    Ip,
    IpAndCredential,
}

impl LockoutScope {
    pub fn as_str(self) -> &'static str {
        match self {
            LockoutScope::Ip => "ip",
            LockoutScope::IpAndCredential => "ip_and_credential",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RateLimitConfig {
    pub ip_burst: u32,
    pub ip_per_minute: u32,
    pub node_burst: u32,
    pub node_per_minute: u32,
    pub lockout_failures: u32,
    pub lockout_window_ms: u64,
    pub lockout_duration_ms: u64,
    pub max_tracked: usize,
    pub lockout_scope: LockoutScope,
    pub max_tracked_credentials: usize,
    pub max_credentials_per_ip: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            ip_burst: 20,
            ip_per_minute: 60,
            node_burst: 5,
            node_per_minute: 6,
            lockout_failures: 5,
            lockout_window_ms: 60_000,
            lockout_duration_ms: 300_000,
            max_tracked: 100_000,
            lockout_scope: LockoutScope::Ip,
            max_tracked_credentials: 100_000,
            max_credentials_per_ip: 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    RateLimited,
    LockedOut,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpOverrideCfg {
    pub cidr: String,
    #[serde(default)]
    pub ip_burst: Option<u32>,
    #[serde(default)]
    pub ip_per_minute: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpOverride {
    pub cidr: Cidr,
    pub ip_burst: Option<u32>,
    pub ip_per_minute: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpOverrides(Vec<IpOverride>);

fn check_burst(what: &str, v: u32) -> Result<(), String> {
    if v == 0 || v > MAX_IP_BURST {
        return Err(format!("{what}: ip_burst must be 1..={MAX_IP_BURST}"));
    }
    Ok(())
}

fn check_per_minute(what: &str, v: u32) -> Result<(), String> {
    if v == 0 || v > MAX_IP_PER_MINUTE {
        return Err(format!(
            "{what}: ip_per_minute must be 1..={MAX_IP_PER_MINUTE}"
        ));
    }
    Ok(())
}

pub fn check_ip_bucket(burst: u32, per_minute: u32) -> Result<(), String> {
    check_burst("ip_burst", burst)?;
    check_per_minute("ip_per_minute", per_minute)
}

impl IpOverrides {
    pub fn build(entries: &[IpOverrideCfg]) -> Result<Self, String> {
        if entries.len() > MAX_CIDR_OVERRIDES {
            return Err(format!(
                "ip_overrides: at most {MAX_CIDR_OVERRIDES} entries"
            ));
        }
        let mut out: Vec<IpOverride> = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            let what = format!("ip_overrides[{i}]");
            let cidr = Cidr::parse(&e.cidr).map_err(|m| format!("{what}: {m}"))?;
            if out.iter().any(|o| o.cidr == cidr) {
                return Err(format!(
                    "{what}: cidr {cidr} is listed twice (ambiguous override)"
                ));
            }
            if e.ip_burst.is_none() && e.ip_per_minute.is_none() {
                return Err(format!("{what}: set ip_burst and/or ip_per_minute"));
            }
            if let Some(v) = e.ip_burst {
                check_burst(&what, v)?;
            }
            if let Some(v) = e.ip_per_minute {
                check_per_minute(&what, v)?;
            }
            out.push(IpOverride {
                cidr,
                ip_burst: e.ip_burst,
                ip_per_minute: e.ip_per_minute,
            });
        }
        Ok(Self(out))
    }

    pub fn entries(&self) -> &[IpOverride] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&IpOverride> {
        self.0
            .iter()
            .filter(|o| o.cidr.contains(ip))
            .max_by_key(|o| o.cidr.prefix())
    }

    pub fn bucket_for(&self, ip: &str, burst: u32, per_minute: u32) -> (u32, u32) {
        match ip.parse::<IpAddr>().ok().and_then(|a| self.lookup(a)) {
            Some(o) => (
                o.ip_burst.unwrap_or(burst),
                o.ip_per_minute.unwrap_or(per_minute),
            ),
            None => (burst, per_minute),
        }
    }
}

#[derive(Debug)]
struct Entry {
    tokens: f64,
    last_refill_ms: u64,
    last_seen_ms: u64,
    failures: Vec<u64>,
    locked_until_ms: u64,
}

impl Entry {
    fn new(burst: u32, now: u64) -> Self {
        Self {
            tokens: f64::from(burst),
            last_refill_ms: now,
            last_seen_ms: now,
            failures: Vec::new(),
            locked_until_ms: 0,
        }
    }
}

#[derive(Debug, Default)]
struct Table {
    map: HashMap<String, Entry>,
}

impl Table {
    fn entry(&mut self, key: &str, burst: u32, now: u64, max: usize) -> &mut Entry {
        if !self.map.contains_key(key) && self.map.len() >= max {
            let mut seen: Vec<(u64, String)> = self
                .map
                .iter()
                .map(|(k, e)| (e.last_seen_ms, k.clone()))
                .collect();
            seen.sort();
            for (_, k) in seen.into_iter().take(max / 4 + 1) {
                self.map.remove(&k);
            }
        }
        let e = self
            .map
            .entry(key.to_string())
            .or_insert_with(|| Entry::new(burst, now));
        e.last_seen_ms = now;
        e
    }
}

type CredKey = Option<[u8; 64]>;

#[derive(Debug)]
struct FailEntry {
    failures: Vec<u64>,
    locked_until_ms: u64,
    last_seen_ms: u64,
}

#[derive(Debug, Default)]
struct IpGroup {
    last_seen_ms: u64,
    by_cred: HashMap<CredKey, FailEntry>,
}

#[derive(Debug, Default)]
struct CredTable {
    groups: HashMap<String, IpGroup>,
    total: usize,
}

fn cred_key(digest: Option<&CryptoDigest>) -> CredKey {
    digest.map(|d| sha3_512_concat(&[d.as_bytes()]))
}

impl CredTable {
    fn locked(&self, ip: &str, key: &CredKey, now: u64) -> bool {
        self.groups
            .get(ip)
            .and_then(|g| g.by_cred.get(key))
            .is_some_and(|e| now < e.locked_until_ms)
    }

    fn evict_global(&mut self, keep: &str) {
        let mut seen: Vec<(u64, String)> = self
            .groups
            .iter()
            .filter(|(ip, _)| ip.as_str() != keep)
            .map(|(ip, g)| (g.last_seen_ms, ip.clone()))
            .collect();
        seen.sort();
        let n = seen.len() / 4 + 1;
        for (_, ip) in seen.into_iter().take(n) {
            if let Some(g) = self.groups.remove(&ip) {
                self.total = self.total.saturating_sub(g.by_cred.len());
            }
        }
    }

    fn entry(
        &mut self,
        ip: &str,
        key: CredKey,
        now: u64,
        max_total: usize,
        max_per_ip: usize,
    ) -> &mut FailEntry {
        let is_new = self
            .groups
            .get(ip)
            .is_none_or(|g| !g.by_cred.contains_key(&key));
        if is_new && self.total >= max_total {
            self.evict_global(ip);
        }
        let g = self.groups.entry(ip.to_string()).or_default();
        g.last_seen_ms = now;
        if is_new && g.by_cred.len() >= max_per_ip.max(1) {
            let victim = g
                .by_cred
                .iter()
                .min_by_key(|(_, e)| (now < e.locked_until_ms, e.last_seen_ms))
                .map(|(k, _)| *k);
            if let Some(v) = victim {
                g.by_cred.remove(&v);
                self.total = self.total.saturating_sub(1);
            }
        }
        if is_new {
            self.total += 1;
        }
        let e = g.by_cred.entry(key).or_insert_with(|| FailEntry {
            failures: Vec::new(),
            locked_until_ms: 0,
            last_seen_ms: now,
        });
        e.last_seen_ms = now;
        e
    }
}

#[derive(Debug, Default)]
struct State {
    ips: Table,
    nodes: Table,
    creds: CredTable,
}

#[derive(Debug)]
pub struct Limiter {
    cfg: RateLimitConfig,
    overrides: IpOverrides,
    state: Mutex<State>,
}

impl Limiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self::with_overrides(cfg, IpOverrides::default())
    }

    pub fn with_overrides(cfg: RateLimitConfig, overrides: IpOverrides) -> Self {
        Self {
            cfg,
            overrides,
            state: Mutex::new(State::default()),
        }
    }

    pub fn config(&self) -> &RateLimitConfig {
        &self.cfg
    }

    pub fn overrides(&self) -> &IpOverrides {
        &self.overrides
    }

    fn check(
        &self,
        node_table: bool,
        key: &str,
        burst: u32,
        per_minute: u32,
        now: u64,
    ) -> Decision {
        let Ok(mut g) = self.state.lock() else {
            return Decision::RateLimited;
        };
        let table = if node_table { &mut g.nodes } else { &mut g.ips };
        let e = table.entry(key, burst, now, self.cfg.max_tracked);
        if now < e.locked_until_ms {
            return Decision::LockedOut;
        }
        let elapsed = now.saturating_sub(e.last_refill_ms) as f64;
        e.tokens = (e.tokens + elapsed * f64::from(per_minute) / 60_000.0).min(f64::from(burst));
        e.last_refill_ms = now;
        if e.tokens >= 1.0 {
            e.tokens -= 1.0;
            Decision::Allow
        } else {
            Decision::RateLimited
        }
    }

    pub fn ip_bucket(&self, ip: &str) -> (u32, u32) {
        self.overrides
            .bucket_for(ip, self.cfg.ip_burst, self.cfg.ip_per_minute)
    }

    pub fn check_ip(&self, ip: &str, now: u64) -> Decision {
        let (burst, per_minute) = self.ip_bucket(ip);
        self.check(false, ip, burst, per_minute, now)
    }

    pub fn check_node(&self, node_id: &str, now: u64) -> Decision {
        self.check(
            true,
            node_id,
            self.cfg.node_burst,
            self.cfg.node_per_minute,
            now,
        )
    }

    pub fn check_credential_lockout(
        &self,
        ip: &str,
        digest: Option<&CryptoDigest>,
        now: u64,
    ) -> Decision {
        if self.cfg.lockout_scope != LockoutScope::IpAndCredential {
            return Decision::Allow;
        }
        let Ok(g) = self.state.lock() else {
            return Decision::LockedOut;
        };
        if g.creds.locked(ip, &cred_key(digest), now) {
            Decision::LockedOut
        } else {
            Decision::Allow
        }
    }

    fn fail(&self, node_table: bool, key: &str, burst: u32, now: u64) {
        let Ok(mut g) = self.state.lock() else {
            return;
        };
        let table = if node_table { &mut g.nodes } else { &mut g.ips };
        let e = table.entry(key, burst, now, self.cfg.max_tracked);
        let window = self.cfg.lockout_window_ms;
        e.failures.retain(|t| now.saturating_sub(*t) <= window);
        e.failures.push(now);
        if e.failures.len() as u32 >= self.cfg.lockout_failures {
            e.locked_until_ms = now.saturating_add(self.cfg.lockout_duration_ms);
            e.failures.clear();
        }
    }

    pub fn record_failure(&self, ip: &str, node_id: Option<&str>, now: u64) {
        let (burst, _) = self.ip_bucket(ip);
        self.fail(false, ip, burst, now);
        if let Some(n) = node_id {
            self.fail(true, n, self.cfg.node_burst, now);
        }
    }

    pub fn record_auth_failure(&self, ip: &str, digest: Option<&CryptoDigest>, now: u64) {
        match self.cfg.lockout_scope {
            LockoutScope::Ip => self.record_failure(ip, None, now),
            LockoutScope::IpAndCredential => {
                let Ok(mut g) = self.state.lock() else {
                    return;
                };
                let e = g.creds.entry(
                    ip,
                    cred_key(digest),
                    now,
                    self.cfg.max_tracked_credentials,
                    self.cfg.max_credentials_per_ip,
                );
                let window = self.cfg.lockout_window_ms;
                e.failures.retain(|t| now.saturating_sub(*t) <= window);
                e.failures.push(now);
                if e.failures.len() as u32 >= self.cfg.lockout_failures {
                    e.locked_until_ms = now.saturating_add(self.cfg.lockout_duration_ms);
                    e.failures.clear();
                }
            }
        }
    }

    pub fn record_success(&self, ip: &str, node_id: &str, now: u64) {
        if let Ok(mut g) = self.state.lock() {
            if let Some(e) = g.ips.map.get_mut(ip) {
                e.failures.clear();
                e.last_seen_ms = now;
            }
            if let Some(e) = g.nodes.map.get_mut(node_id) {
                e.failures.clear();
                e.last_seen_ms = now;
            }
        }
    }

    pub fn record_auth_success(&self, ip: &str, digest: &CryptoDigest, node_id: &str, now: u64) {
        self.record_success(ip, node_id, now);
        if self.cfg.lockout_scope == LockoutScope::IpAndCredential {
            if let Ok(mut g) = self.state.lock() {
                let k = cred_key(Some(digest));
                if let Some(e) = g
                    .creds
                    .groups
                    .get_mut(ip)
                    .and_then(|x| x.by_cred.get_mut(&k))
                {
                    e.failures.clear();
                    e.last_seen_ms = now;
                }
            }
        }
    }

    pub fn credential_lockout_len(&self) -> usize {
        self.state.lock().map(|g| g.creds.total).unwrap_or(0)
    }

    pub fn ip_table_len(&self) -> usize {
        self.state.lock().map(|g| g.ips.map.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_and_locks_out() {
        let l = Limiter::new(RateLimitConfig {
            ip_burst: 2,
            ip_per_minute: 60,
            lockout_failures: 2,
            lockout_duration_ms: 10_000,
            ..Default::default()
        });
        assert_eq!(l.check_ip("a", 0), Decision::Allow);
        assert_eq!(l.check_ip("a", 0), Decision::Allow);
        assert_eq!(l.check_ip("a", 0), Decision::RateLimited);
        assert_eq!(l.check_ip("a", 1000), Decision::Allow);
        l.record_failure("b", None, 0);
        l.record_failure("b", None, 1);
        assert_eq!(l.check_ip("b", 5), Decision::LockedOut);
        assert_eq!(l.check_ip("b", 10_005), Decision::Allow);
    }
}
