//! Owner-managed identity map: UID -> agent_id.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct IdentityMap {
    inner: BTreeMap<u32, String>,
}

impl IdentityMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_toml(text: &str) -> Result<Self, String> {
        let mut m = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("invalid identity line: {line}"))?;
            let uid: u32 = k
                .trim()
                .parse()
                .map_err(|_| format!("invalid uid in identity line: {line}"))?;
            let agent = v.trim().trim_matches('"').to_string();
            if agent.is_empty() {
                return Err(format!("empty agent in identity line: {line}"));
            }
            if !seen.insert(uid) {
                return Err(format!("duplicate uid in identity map: {uid}"));
            }
            m.insert(uid, agent);
        }
        Ok(Self { inner: m })
    }

    pub fn validate_agents(
        &self,
        policy: &agent_enforcer_core::policy::Policy,
    ) -> Result<(), String> {
        for agent in self.inner.values() {
            if !policy.agents.contains_key(agent) {
                return Err(format!("unknown agent in identity map: {agent}"));
            }
        }
        Ok(())
    }

    pub fn insert(&mut self, uid: u32, agent: String) {
        self.inner.insert(uid, agent);
    }

    pub fn get(&self, uid: &u32) -> Option<&String> {
        self.inner.get(uid)
    }

    pub fn contains(&self, uid: &u32) -> bool {
        self.inner.contains_key(uid)
    }
}
