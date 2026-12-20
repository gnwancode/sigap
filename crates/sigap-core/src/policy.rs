use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;

use crate::domain::Finding;

/// Networks that must never be blocked, regardless of what a detector reports.
#[derive(Debug, Clone, Default)]
pub struct NeverBan {
    nets: Vec<(IpNet, String)>,
}

impl NeverBan {
    pub fn new(entries: impl IntoIterator<Item = (IpNet, String)>) -> Self {
        Self {
            nets: entries.into_iter().collect(),
        }
    }

    pub fn add(&mut self, net: IpNet, reason: impl Into<String>) {
        let reason = reason.into();
        if !self.nets.iter().any(|(n, _)| *n == net) {
            self.nets.push((net, reason));
        }
    }

    /// Returns the reason this address is protected.
    pub fn check(&self, ip: IpAddr) -> Option<&str> {
        self.nets
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, reason)| reason.as_str())
    }

    pub fn len(&self) -> usize {
        self.nets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Emit,
    Suppress(&'static str),
}

/// Deduplication and global rate limiting. Detectors stay simple; this is the
/// only place that decides whether a finding is worth a human's attention.
pub struct PolicyEngine {
    never_ban: NeverBan,
    dedup_window: Duration,
    max_per_minute: usize,
    seen: Mutex<HashMap<String, DateTime<Utc>>>,
    recent: Mutex<VecDeque<DateTime<Utc>>>,
}

impl PolicyEngine {
    pub fn new(never_ban: NeverBan, dedup_window: Duration, max_per_minute: usize) -> Self {
        Self {
            never_ban,
            dedup_window,
            max_per_minute: max_per_minute.max(1),
            seen: Mutex::new(HashMap::new()),
            recent: Mutex::new(VecDeque::new()),
        }
    }

    pub fn never_ban(&self) -> &NeverBan {
        &self.never_ban
    }

    pub fn evaluate(&self, finding: &Finding, now: DateTime<Utc>) -> Decision {
        {
            let mut recent = self.recent.lock().expect("policy lock poisoned");
            while let Some(front) = recent.front() {
                if now - *front > Duration::seconds(60) {
                    recent.pop_front();
                } else {
                    break;
                }
            }
            if recent.len() >= self.max_per_minute {
                return Decision::Suppress("global rate limit");
            }
            recent.push_back(now);
        }

        let mut seen = self.seen.lock().expect("policy lock poisoned");
        if let Some(prev) = seen.get(&finding.dedup_key) {
            if now - *prev < self.dedup_window {
                return Decision::Suppress("duplicate within dedup window");
            }
        }
        seen.insert(finding.dedup_key.clone(), now);
        // Keep the map bounded during long uptimes.
        if seen.len() > 4096 {
            seen.retain(|_, ts| now - *ts < self.dedup_window);
        }
        Decision::Emit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Severity, Subject};

    fn finding(key: &str) -> Finding {
        Finding::new(
            "test",
            Severity::Medium,
            80,
            "t",
            "d",
            Subject::Host,
            serde_json::json!({}),
            key,
            Utc::now(),
        )
    }

    #[test]
    fn suppresses_duplicates_until_window_expires() {
        let policy = PolicyEngine::new(NeverBan::default(), Duration::seconds(60), 100);
        let now = Utc::now();
        assert_eq!(policy.evaluate(&finding("a"), now), Decision::Emit);
        assert_eq!(
            policy.evaluate(&finding("a"), now + Duration::seconds(30)),
            Decision::Suppress("duplicate within dedup window")
        );
        assert_eq!(
            policy.evaluate(&finding("a"), now + Duration::seconds(61)),
            Decision::Emit
        );
    }

    #[test]
    fn enforces_global_rate_limit() {
        let policy = PolicyEngine::new(NeverBan::default(), Duration::seconds(0), 2);
        let now = Utc::now();
        assert_eq!(policy.evaluate(&finding("a"), now), Decision::Emit);
        assert_eq!(policy.evaluate(&finding("b"), now), Decision::Emit);
        assert_eq!(
            policy.evaluate(&finding("c"), now),
            Decision::Suppress("global rate limit")
        );
    }

    #[test]
    fn never_ban_matches_subnets() {
        let mut nb = NeverBan::default();
        nb.add("10.0.0.0/8".parse().unwrap(), "admin lan");
        assert_eq!(nb.check("10.1.2.3".parse().unwrap()), Some("admin lan"));
        assert!(nb.check("203.0.113.5".parse().unwrap()).is_none());
    }
}
