//! Native Nexus CDN multi-edge routing.
//!
//! `files.nexus-cdn.com` throttles downloads per edge POP IP rather than per
//! account or source IP. When enabled for a matching host, MDM's resolver
//! hands each new TCP connection a rotated list of live CDN edge IPs (skipping
//! the single-winner race in `dns.rs`), so parallel HTTP/1.1 segments naturally
//! spread across every live edge with no external proxy or script.
//!
//! Edges are discovered from built-in seeds, user-supplied extra IPs, system
//! DNS, known regional `*.nexus-cdn.com` subdomains, Cloudflare DoH, and Google
//! DoH across diverse global ECS prefixes, then probed over TCP port 443 and
//! ordered by measured RTT.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use url::Url;

use crate::net::Route;

/// Default Nexus Mods free CDN hostname.
pub const TARGET_HOST: &str = "files.nexus-cdn.com";
/// Default parallel connections used when multi-edge acceleration is enabled.
pub const DEFAULT_CONNECTIONS: u32 = 64;
/// Default interval between background edge rediscoveries (minutes).
pub const DEFAULT_REFRESH_MINUTES: u32 = 30;
/// Port probed when checking whether a candidate edge IP is live.
const PROBE_PORT: u16 = 443;
/// Timeout per candidate TCP probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// Timeout per DoH discovery query.
const DOH_TIMEOUT: Duration = Duration::from_secs(6);

/// Verified live anycast edge IPs for `files.nexus-cdn.com`.
pub const SEED_IPS: &[&str] = &[
    "89.187.191.30",
    "185.229.191.156",
    "84.17.40.58",
    "95.173.216.220",
    "169.150.243.139",
    "143.244.60.47",
    "89.187.185.168",
];

/// Known regional hostnames under `nexus-cdn.com` checked during discovery.
const REGIONAL_SUBDOMAINS: &[&str] = &[
    "prague",
    "amsterdam",
    "paris",
    "chicago",
    "miami",
    "dallas",
    "singapore",
    "la",
    "losangeles",
    "montreal",
    "roubaix",
];

/// Diverse global EDNS Client Subnet prefixes so Google DoH returns all
/// regional anycast edges.
const ECS_SUBNETS: &[&str] = &[
    "8.8.8.0/24",
    "12.0.0.0/24",
    "24.0.0.0/24",
    "73.0.0.0/24",
    "96.0.0.0/24",
    "81.2.69.0/24",
    "80.255.0.0/16",
    "213.46.192.0/24",
    "83.0.0.0/24",
    "95.219.33.0/24",
    "202.12.27.0/24",
    "168.126.63.0/24",
    "165.21.0.0/24",
    "114.114.114.0/24",
    "49.0.0.0/24",
    "200.160.2.0/24",
    "186.0.0.0/24",
    "41.0.0.0/24",
    "1.1.1.0/24",
];

/// User configuration for native Nexus CDN multi-edge routing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NexusConfig {
    /// Turn multi-edge rotation on for `host`.
    pub enabled: bool,
    /// Periodically discover live edge IPs via DoH + regional DNS.
    pub auto_discover: bool,
    /// Default connection count applied to `host` when enabled (1..=128).
    pub connections: u32,
    /// Minutes between background refreshes (0 disables periodic refresh).
    pub refresh_minutes: u32,
    /// Target hostname (default `files.nexus-cdn.com`).
    pub host: String,
    /// Extra seed edge IPs (IPv4 or IPv6), kept as text so hand-edited files
    /// never fail deserialization.
    pub extra_ips: Vec<String>,
}

impl Default for NexusConfig {
    fn default() -> Self {
        NexusConfig {
            enabled: false,
            auto_discover: true,
            connections: DEFAULT_CONNECTIONS,
            refresh_minutes: DEFAULT_REFRESH_MINUTES,
            host: TARGET_HOST.to_owned(),
            extra_ips: Vec::new(),
        }
    }
}

impl NexusConfig {
    /// Normalized target hostname (empty falls back to [`TARGET_HOST`]).
    pub fn target_host(&self) -> &str {
        let h = self.host.trim();
        if h.is_empty() { TARGET_HOST } else { h }
    }

    /// True if `host` (case-insensitive, trailing dot ignored) matches this config.
    pub fn matches_host(&self, host: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let target = self.target_host().trim_end_matches('.');
        let candidate = host.trim().trim_end_matches('.');
        candidate.eq_ignore_ascii_case(target)
    }

    /// True if `url`'s host matches this config.
    pub fn matches_url(&self, url: &Url) -> bool {
        url.host_str().is_some_and(|h| self.matches_host(h))
    }

    /// Clamped connection count for matching downloads.
    pub fn clamped_connections(&self) -> u32 {
        self.connections
            .clamp(1, crate::download::MAX_CONNECTIONS_UNLOCKED)
    }

    /// Valid parsed extra edge IPs from [`Self::extra_ips`].
    pub fn parsed_extra_ips(&self) -> Vec<IpAddr> {
        self.extra_ips
            .iter()
            .filter_map(|s| s.trim().trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .collect()
    }
}

/// Parse extra edge IPs typed in a multi-line or comma/space-separated text box.
/// Returns normalized IP strings, or `Err` naming the first invalid token.
pub fn parse_extra_ips(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tok in text
        .split([',', ';', ' ', '\t', '\r', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ip = tok
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .map_err(|_| tok.to_owned())?;
        let s = ip.to_string();
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    Ok(out)
}

/// One edge's public status snapshot for the UI / CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeSnapshot {
    pub ip: IpAddr,
    pub rtt_ms: Option<u64>,
    pub assigned: u64,
    pub failures: u64,
    pub cooldown_sec: u64,
}

/// Whole pool's public status snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolStatus {
    pub host: String,
    pub refreshing: bool,
    pub last_refresh_unix: Option<i64>,
    pub edges: Vec<EdgeSnapshot>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug)]
struct EdgeEntry {
    ip: IpAddr,
    rtt_ms: Option<u64>,
    assigned: u64,
    failures: u64,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
}

impl EdgeEntry {
    fn new(ip: IpAddr, rtt_ms: Option<u64>) -> Self {
        EdgeEntry {
            ip,
            rtt_ms,
            assigned: 0,
            failures: 0,
            consecutive_failures: 0,
            cooldown_until: None,
        }
    }

    fn available(&self, now: Instant) -> bool {
        self.cooldown_until.is_none_or(|until| now >= until)
    }

    fn cooldown_sec(&self, now: Instant) -> u64 {
        self.cooldown_until
            .and_then(|until| until.checked_duration_since(now))
            .map_or(0, |d| d.as_secs())
    }
}

struct PoolInner {
    host: String,
    edges: Vec<EdgeEntry>,
    cursor: usize,
    last_refresh: Option<Instant>,
    last_refresh_unix: Option<i64>,
    last_error: Option<String>,
}

/// Thread-safe pool of live Nexus CDN edges shared across all downloads.
pub struct EdgePool {
    inner: Mutex<PoolInner>,
    refreshing: AtomicBool,
}

impl Default for EdgePool {
    fn default() -> Self {
        Self::with_seeds(TARGET_HOST, &seed_ips())
    }
}

impl EdgePool {
    /// Build a pool initialized with `ips` for `host`.
    pub fn with_seeds(host: &str, ips: &[IpAddr]) -> Self {
        let mut seen = HashSet::new();
        let edges = ips
            .iter()
            .copied()
            .filter(|ip| seen.insert(*ip))
            .map(|ip| EdgeEntry::new(ip, None))
            .collect();
        EdgePool {
            inner: Mutex::new(PoolInner {
                host: host.to_ascii_lowercase(),
                edges,
                cursor: 0,
                last_refresh: None,
                last_refresh_unix: None,
                last_error: None,
            }),
            refreshing: AtomicBool::new(false),
        }
    }

    /// Return the pool's edge IPs rotated so the next connection picks a fresh
    /// edge first, followed by the remaining edges as failover.
    pub fn next_order(&self, cfg: &NexusConfig) -> Vec<IpAddr> {
        let mut inner = self.inner.lock().unwrap();
        let target = cfg.target_host().to_ascii_lowercase();
        if inner.host != target {
            inner.host = target.clone();
            inner.edges = initial_ips(cfg)
                .into_iter()
                .map(|ip| EdgeEntry::new(ip, None))
                .collect();
            inner.cursor = 0;
            inner.last_refresh = None;
            inner.last_refresh_unix = None;
        }
        // Ensure any newly configured extra IPs are immediately usable.
        for ip in cfg.parsed_extra_ips() {
            if !inner.edges.iter().any(|e| e.ip == ip) {
                inner.edges.push(EdgeEntry::new(ip, None));
            }
        }
        if inner.edges.is_empty() {
            return initial_ips(cfg);
        }

        let now = Instant::now();
        let n = inner.edges.len();
        let start = inner.cursor % n;
        inner.cursor = (start + 1) % n;

        let mut avail = Vec::with_capacity(n);
        let mut cooling = Vec::new();
        for offset in 0..n {
            let idx = (start + offset) % n;
            if inner.edges[idx].available(now) {
                avail.push(idx);
            } else {
                cooling.push(idx);
            }
        }
        let chosen_idx = avail.first().copied().or_else(|| {
            cooling
                .iter()
                .copied()
                .min_by_key(|&i| inner.edges[i].cooldown_until)
        });
        if let Some(i) = chosen_idx {
            inner.edges[i].assigned += 1;
        }

        let mut out = Vec::with_capacity(n);
        for i in avail {
            out.push(inner.edges[i].ip);
        }
        for i in cooling {
            out.push(inner.edges[i].ip);
        }
        out
    }

    /// Record a successful connection to `ip`.
    pub fn record_ok(&self, ip: IpAddr) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(e) = inner.edges.iter_mut().find(|e| e.ip == ip) {
            e.consecutive_failures = 0;
            e.cooldown_until = None;
        }
    }

    /// Record a failed connection to `ip`, applying exponential cooldown.
    pub fn record_failure(&self, ip: IpAddr) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(e) = inner.edges.iter_mut().find(|e| e.ip == ip) {
            e.failures += 1;
            e.consecutive_failures += 1;
            let secs = (15u64 << e.consecutive_failures.saturating_sub(1).min(3)).min(120);
            e.cooldown_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    /// Snapshot current pool status for UI/CLI display.
    pub fn status(&self) -> PoolStatus {
        let now = Instant::now();
        let inner = self.inner.lock().unwrap();
        PoolStatus {
            host: inner.host.clone(),
            refreshing: self.refreshing.load(Ordering::Relaxed),
            last_refresh_unix: inner.last_refresh_unix,
            edges: inner
                .edges
                .iter()
                .map(|e| EdgeSnapshot {
                    ip: e.ip,
                    rtt_ms: e.rtt_ms,
                    assigned: e.assigned,
                    failures: e.failures,
                    cooldown_sec: e.cooldown_sec(now),
                })
                .collect(),
            last_error: inner.last_error.clone(),
        }
    }

    /// Whether a background refresh should run according to `cfg`.
    pub fn needs_refresh(&self, cfg: &NexusConfig) -> bool {
        if !cfg.auto_discover || self.refreshing.load(Ordering::Relaxed) {
            return false;
        }
        let inner = self.inner.lock().unwrap();
        match inner.last_refresh {
            None => true,
            Some(_) if cfg.refresh_minutes == 0 => false,
            Some(at) => at.elapsed() >= Duration::from_secs(u64::from(cfg.refresh_minutes) * 60),
        }
    }

    /// Spawn a non-blocking background refresh if one is due.
    pub fn maybe_refresh(self: &Arc<Self>, cfg: &NexusConfig, route: &Route) {
        if !self.needs_refresh(cfg) {
            return;
        }
        if self
            .refreshing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let pool = self.clone();
        let cfg = cfg.clone();
        let route = route.clone();
        tokio::spawn(async move {
            let _ = pool.run_refresh(&cfg, &route).await;
            pool.refreshing.store(false, Ordering::Release);
        });
    }

    /// Run discovery + TCP:443 RTT probes now and update the pool.
    pub async fn refresh(&self, cfg: &NexusConfig, route: &Route) -> Result<Vec<(IpAddr, u64)>, String> {
        if self
            .refreshing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            let inner = self.inner.lock().unwrap();
            return Ok(inner
                .edges
                .iter()
                .filter_map(|e| e.rtt_ms.map(|r| (e.ip, r)))
                .collect());
        }
        let res = self.run_refresh(cfg, route).await;
        self.refreshing.store(false, Ordering::Release);
        res
    }

    async fn run_refresh(&self, cfg: &NexusConfig, route: &Route) -> Result<Vec<(IpAddr, u64)>, String> {
        let host = cfg.target_host().to_ascii_lowercase();
        let candidates = discover_candidates(&host, cfg).await;
        let mut live = probe_all(&candidates, route).await;
        live.sort_by_key(|&(_, rtt)| rtt);

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as i64);

        let mut inner = self.inner.lock().unwrap();
        inner.host = host;
        inner.last_refresh = Some(Instant::now());
        inner.last_refresh_unix = now_unix;

        if live.is_empty() {
            let msg = "No reachable CDN edges responded to probe".to_owned();
            inner.last_error = Some(msg.clone());
            return Err(msg);
        }

        let prev: std::collections::HashMap<IpAddr, (u64, u64)> = inner
            .edges
            .iter()
            .map(|e| (e.ip, (e.assigned, e.failures)))
            .collect();
        inner.edges = live
            .iter()
            .map(|&(ip, rtt)| {
                let mut entry = EdgeEntry::new(ip, Some(rtt));
                if let Some(&(assigned, failures)) = prev.get(&ip) {
                    entry.assigned = assigned;
                    entry.failures = failures;
                }
                entry
            })
            .collect();
        if inner.cursor >= inner.edges.len() {
            inner.cursor = 0;
        }
        inner.last_error = None;
        Ok(live)
    }
}

/// Process-wide shared pool used by downloads and the Options status dialog.
pub fn shared_pool() -> &'static Arc<EdgePool> {
    static POOL: OnceLock<Arc<EdgePool>> = OnceLock::new();
    POOL.get_or_init(|| Arc::new(EdgePool::default()))
}

/// Parsed built-in seed IPs.
pub fn seed_ips() -> Vec<IpAddr> {
    SEED_IPS.iter().filter_map(|s| s.parse().ok()).collect()
}

fn initial_ips(cfg: &NexusConfig) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for ip in cfg.parsed_extra_ips() {
        if seen.insert(ip) {
            out.push(ip);
        }
    }
    if cfg.target_host().eq_ignore_ascii_case(TARGET_HOST) {
        for ip in seed_ips() {
            if seen.insert(ip) {
                out.push(ip);
            }
        }
    }
    out
}

async fn discover_candidates(host: &str, cfg: &NexusConfig) -> Vec<IpAddr> {
    let mut out = initial_ips(cfg);
    let mut seen: HashSet<IpAddr> = out.iter().copied().collect();

    let mut push = |ips: Vec<IpAddr>| {
        for ip in ips {
            if seen.insert(ip) {
                out.push(ip);
            }
        }
    };

    // System DNS for the target host.
    if let Ok(addrs) = tokio::net::lookup_host((host, PROBE_PORT)).await {
        push(addrs.map(|a| a.ip()).collect());
    }

    if !cfg.auto_discover {
        return out;
    }

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(DOH_TIMEOUT)
        .user_agent("mdm-nexus-edges/1")
        .build();

    let mut set = JoinSet::new();

    // Regional subdomains under nexus-cdn.com.
    if host.eq_ignore_ascii_case(TARGET_HOST)
        && let Some((_, base)) = host.split_once('.')
    {
        for sub in REGIONAL_SUBDOMAINS {
            let name = format!("{sub}.{base}");
            set.spawn(async move {
                tokio::net::lookup_host((name.as_str(), PROBE_PORT))
                    .await
                    .map(|it| it.map(|a| a.ip()).collect::<Vec<_>>())
                    .unwrap_or_default()
            });
        }
    }

    if let Ok(client) = client {
        // Cloudflare DoH.
        {
            let c = client.clone();
            let h = host.to_owned();
            set.spawn(async move { doh_cloudflare(&c, &h).await });
        }
        // Google DoH across global ECS prefixes.
        for ecs in ECS_SUBNETS {
            let c = client.clone();
            let h = host.to_owned();
            let ecs = (*ecs).to_owned();
            set.spawn(async move { doh_google(&c, &h, &ecs).await });
        }
    }

    while let Some(res) = set.join_next().await {
        if let Ok(ips) = res {
            push(ips);
        }
    }

    out
}

async fn doh_google(client: &reqwest::Client, host: &str, ecs: &str) -> Vec<IpAddr> {
    let url = match Url::parse_with_params(
        "https://dns.google/resolve",
        &[("name", host), ("type", "A"), ("edns_client_subnet", ecs)],
    ) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };
    parse_doh_json(client.get(url).send().await)
        .await
}

async fn doh_cloudflare(client: &reqwest::Client, host: &str) -> Vec<IpAddr> {
    let url = match Url::parse_with_params(
        "https://cloudflare-dns.com/dns-query",
        &[("name", host), ("type", "A")],
    ) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };
    parse_doh_json(
        client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .send()
            .await,
    )
    .await
}

async fn parse_doh_json(resp: Result<reqwest::Response, reqwest::Error>) -> Vec<IpAddr> {
    let Ok(r) = resp else { return Vec::new() };
    let Ok(bytes) = r.bytes().await else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Vec::new();
    };
    v.get("Answer")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .filter(|item| item.get("type").and_then(|t| t.as_u64()) == Some(1))
        .filter_map(|item| item.get("data").and_then(|d| d.as_str()))
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect()
}

async fn probe_all(candidates: &[IpAddr], route: &Route) -> Vec<(IpAddr, u64)> {
    let mut set = JoinSet::new();
    for &ip in candidates {
        let route = route.clone();
        set.spawn(async move {
            let started = Instant::now();
            let addr = SocketAddr::new(ip, PROBE_PORT);
            match tokio::time::timeout(PROBE_TIMEOUT, crate::net::tcp_connect(&route, addr)).await {
                Ok(Ok(_stream)) => Some((ip, started.elapsed().as_millis() as u64)),
                _ => None,
            }
        });
    }
    let mut live = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(item)) = res {
            live.push(item);
        }
    }
    live
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matching_respects_enabled_and_case() {
        let mut cfg = NexusConfig::default();
        assert!(!cfg.matches_host("files.nexus-cdn.com"));
        cfg.enabled = true;
        assert!(cfg.matches_host("files.nexus-cdn.com"));
        assert!(cfg.matches_host("FILES.NEXUS-CDN.COM."));
        assert!(!cfg.matches_host("example.com"));
        let u = Url::parse("https://files.nexus-cdn.com/ad/b7/4f/id?md5=x").unwrap();
        assert!(cfg.matches_url(&u));
        cfg.host = "custom.nexus-cdn.com".into();
        assert!(!cfg.matches_host("files.nexus-cdn.com"));
        assert!(cfg.matches_host("custom.nexus-cdn.com"));
    }

    #[test]
    fn parse_extra_ips_normalizes_and_rejects_bad_tokens() {
        let parsed =
            parse_extra_ips("89.187.191.30, 185.229.191.156\n89.187.191.30 [2001:db8::1]").unwrap();
        assert_eq!(
            parsed,
            vec!["89.187.191.30", "185.229.191.156", "2001:db8::1"]
        );
        assert_eq!(parse_extra_ips("1.2.3.4 not-an-ip"), Err("not-an-ip".into()));
    }

    #[test]
    fn pool_rotates_and_cools_down_failing_edges() {
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "2.2.2.2".parse().unwrap();
        let c: IpAddr = "3.3.3.3".parse().unwrap();
        let pool = EdgePool::with_seeds(TARGET_HOST, &[a, b, c]);
        let cfg = NexusConfig {
            enabled: true,
            ..Default::default()
        };

        let first = pool.next_order(&cfg);
        let second = pool.next_order(&cfg);
        let third = pool.next_order(&cfg);
        assert_eq!(first[0], a);
        assert_eq!(second[0], b);
        assert_eq!(third[0], c);
        assert_eq!(first.len(), 3);

        // Failing `a` pushes it behind `b` and `c` while cooling down.
        pool.record_failure(a);
        let after = pool.next_order(&cfg);
        assert_eq!(after.last(), Some(&a));
        assert_ne!(after[0], a);
    }

    #[test]
    fn config_round_trips_with_defaults() {
        let old: NexusConfig = serde_json::from_str("{}").unwrap();
        assert!(!old.enabled);
        assert!(old.auto_discover);
        assert_eq!(old.connections, DEFAULT_CONNECTIONS);
        assert_eq!(old.host, TARGET_HOST);
        let cfg = NexusConfig {
            enabled: true,
            auto_discover: false,
            connections: 48,
            refresh_minutes: 15,
            host: "files.nexus-cdn.com".into(),
            extra_ips: vec!["1.2.3.4".into()],
        };
        let s = serde_json::to_string(&cfg).unwrap();
        let back: NexusConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(back, cfg);
    }
}
