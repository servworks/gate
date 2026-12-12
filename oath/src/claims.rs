use std::collections::{BTreeMap, BTreeSet};

use glob::{MatchOptions, Pattern};
use serde::{Deserialize, Serialize};

pub const SERVWORKS_CLAIMS_KEY: &str = "https://jwt.servworks.dev/v1";

pub fn glob_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let opts = MatchOptions {
        case_sensitive: true,
        require_literal_separator: false,
        require_literal_leading_dot: false,
    };
    Pattern::new(pattern).is_ok_and(|p| p.matches_with(value, opts))
}

pub fn glob_matches_literal_slash(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return !value.contains('/');
    }
    let opts = MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    Pattern::new(pattern).is_ok_and(|p| p.matches_with(value, opts))
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

fn pattern_covered_by(holder_pat: &str, req_pat: &str, literal_slash: bool) -> bool {
    if holder_pat == req_pat {
        return true;
    }
    if holder_pat == "*" {
        return !literal_slash || !req_pat.contains('/');
    }
    if has_glob_meta(req_pat) {
        return false;
    }
    if literal_slash {
        glob_matches_literal_slash(holder_pat, req_pat)
    } else {
        glob_matches(holder_pat, req_pat)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadWriteAdmin {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub admin: bool,
}

impl ReadWriteAdmin {
    pub fn full() -> Self {
        Self {
            read: true,
            write: true,
            admin: true,
        }
    }

    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.admin |= other.admin;
    }

    pub fn covers(&self, requested: &Self) -> bool {
        if self.admin {
            return true;
        }
        (!requested.admin)
            && (!requested.write || self.write)
            && (!requested.read || self.read || self.write)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankAccess {
    #[serde(default)]
    pub caches: BTreeMap<String, ReadWriteAdmin>,
}

impl BankAccess {
    pub fn merge_or(&mut self, other: &Self) {
        for (pat, perm) in &other.caches {
            self.caches.entry(pat.clone()).or_default().merge_or(perm);
        }
    }

    pub fn cache_perms(&self, top_admin: bool, cache: &str) -> ReadWriteAdmin {
        if top_admin {
            return ReadWriteAdmin::full();
        }
        let mut merged = ReadWriteAdmin::default();
        for (pat, perm) in &self.caches {
            if glob_matches(pat, cache) {
                merged.merge_or(perm);
            }
        }
        merged
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        if caller_admin {
            return true;
        }
        requested.caches.iter().all(|(req_pat, req_perm)| {
            let mut merged = ReadWriteAdmin::default();
            for (pat, perm) in &self.caches {
                if pattern_covered_by(pat, req_pat, false) {
                    merged.merge_or(perm);
                }
            }
            merged.covers(req_perm)
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastRepoPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub trigger: bool,
    #[serde(default)]
    pub control: bool,
    #[serde(default)]
    pub register: bool,
    #[serde(default)]
    pub exec: bool,
    #[serde(default)]
    pub admin: bool,
}

impl CastRepoPermissions {
    pub fn full() -> Self {
        Self {
            read: true,
            trigger: true,
            control: true,
            register: true,
            exec: true,
            admin: true,
        }
    }

    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.trigger |= other.trigger;
        self.control |= other.control;
        self.register |= other.register;
        self.exec |= other.exec;
        self.admin |= other.admin;
    }

    pub fn covers(&self, requested: &Self) -> bool {
        if self.admin {
            return true;
        }
        (!requested.admin)
            && (!requested.read || self.read)
            && (!requested.trigger || self.trigger)
            && (!requested.control || self.control)
            && (!requested.register || self.register)
            && (!requested.exec || self.exec)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastAccess {
    #[serde(default)]
    pub exec: bool,
    #[serde(default)]
    pub repos: BTreeMap<String, CastRepoPermissions>,
}

impl CastAccess {
    pub fn merge_or(&mut self, other: &Self) {
        self.exec |= other.exec;
        for (pat, perm) in &other.repos {
            self.repos.entry(pat.clone()).or_default().merge_or(perm);
        }
    }

    pub fn repo_perms(&self, top_admin: bool, repo: &str) -> CastRepoPermissions {
        if top_admin {
            return CastRepoPermissions::full();
        }
        let mut merged = CastRepoPermissions::default();
        for (pat, perm) in &self.repos {
            if glob_matches(pat, repo) {
                merged.merge_or(perm);
            }
        }
        merged
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        if caller_admin {
            return true;
        }
        if requested.exec && !self.exec {
            return false;
        }
        requested.repos.iter().all(|(req_pat, req_perm)| {
            let mut merged = CastRepoPermissions::default();
            for (pat, perm) in &self.repos {
                if pattern_covered_by(pat, req_pat, false) {
                    merged.merge_or(perm);
                }
            }
            merged.covers(req_perm)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiloPermission {
    Read,
    Write,
    Delete,
    Admin,
    CreateBucket,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiloBucketPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub delete: bool,
    #[serde(default)]
    pub admin: bool,
}

impl SiloBucketPermissions {
    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.delete |= other.delete;
        self.admin |= other.admin;
    }

    pub fn covers(&self, requested: &Self) -> bool {
        if self.admin {
            return true;
        }
        (!requested.admin)
            && (!requested.read || self.read)
            && (!requested.write || self.write)
            && (!requested.delete || self.delete)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiloPrefixPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub delete: bool,
}

impl SiloPrefixPermissions {
    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.delete |= other.delete;
    }

    pub fn covers(&self, requested: &Self) -> bool {
        (!requested.read || self.read)
            && (!requested.write || self.write)
            && (!requested.delete || self.delete)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiloAccess {
    #[serde(default)]
    pub create_bucket: bool,
    #[serde(default)]
    pub buckets: BTreeMap<String, SiloBucketPermissions>,
    #[serde(default)]
    pub prefixes: BTreeMap<String, SiloPrefixPermissions>,
}

impl SiloAccess {
    pub fn merge_or(&mut self, other: &Self) {
        self.create_bucket |= other.create_bucket;
        for (pat, perm) in &other.buckets {
            self.buckets.entry(pat.clone()).or_default().merge_or(perm);
        }
        for (pat, perm) in &other.prefixes {
            self.prefixes.entry(pat.clone()).or_default().merge_or(perm);
        }
    }

    pub fn allows(
        &self,
        top_admin: bool,
        bucket: &str,
        key: Option<&str>,
        perm: SiloPermission,
    ) -> bool {
        if top_admin {
            return true;
        }
        let mut bucket_perm = SiloBucketPermissions::default();
        for (pat, p) in &self.buckets {
            if glob_matches_literal_slash(pat, bucket) {
                bucket_perm.merge_or(p);
            }
        }
        if bucket_perm.admin {
            return true;
        }
        if perm == SiloPermission::CreateBucket {
            return self.create_bucket;
        }
        let bucket_ok = match perm {
            SiloPermission::Read => bucket_perm.read,
            SiloPermission::Write => bucket_perm.write,
            SiloPermission::Delete => bucket_perm.delete,
            SiloPermission::Admin => false,
            SiloPermission::CreateBucket => self.create_bucket,
        };
        if bucket_ok {
            return true;
        }
        if let Some(obj_key) = key {
            let full = format!("{bucket}/{obj_key}");
            let mut prefix_perm = SiloPrefixPermissions::default();
            for (pat, p) in &self.prefixes {
                if glob_matches(pat, &full) {
                    prefix_perm.merge_or(p);
                }
            }
            return match perm {
                SiloPermission::Read => prefix_perm.read,
                SiloPermission::Write => prefix_perm.write,
                SiloPermission::Delete => prefix_perm.delete,
                SiloPermission::Admin | SiloPermission::CreateBucket => false,
            };
        }
        false
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        if caller_admin {
            return true;
        }
        if requested.create_bucket && !self.create_bucket {
            return false;
        }
        let buckets_ok = requested.buckets.iter().all(|(req_pat, req_perm)| {
            let mut merged = SiloBucketPermissions::default();
            for (pat, perm) in &self.buckets {
                if pattern_covered_by(pat, req_pat, true) {
                    merged.merge_or(perm);
                }
            }
            merged.covers(req_perm)
        });
        if !buckets_ok {
            return false;
        }
        requested.prefixes.iter().all(|(req_pat, req_perm)| {
            if let Some((bucket_part, _)) = req_pat.split_once('/') {
                let mut b_merged = SiloBucketPermissions::default();
                for (pat, perm) in &self.buckets {
                    if pattern_covered_by(pat, bucket_part, true) {
                        b_merged.merge_or(perm);
                    }
                }
                let as_prefix = SiloPrefixPermissions {
                    read: b_merged.read || b_merged.admin,
                    write: b_merged.write || b_merged.admin,
                    delete: b_merged.delete || b_merged.admin,
                };
                if as_prefix.covers(req_perm) {
                    return true;
                }
            }
            let mut p_merged = SiloPrefixPermissions::default();
            for (pat, perm) in &self.prefixes {
                if pattern_covered_by(pat, req_pat, false) {
                    p_merged.merge_or(perm);
                }
            }
            p_merged.covers(req_perm)
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VecoAccess {
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub repos: BTreeMap<String, ReadWriteAdmin>,
}

impl VecoAccess {
    pub fn merge_or(&mut self, other: &Self) {
        let mut set: BTreeSet<String> = self.scopes.iter().cloned().collect();
        for s in &other.scopes {
            set.insert(s.clone());
        }
        self.scopes = set.into_iter().collect();
        for (pat, perm) in &other.repos {
            self.repos.entry(pat.clone()).or_default().merge_or(perm);
        }
    }

    pub fn repo_perms(&self, top_admin: bool, repo: &str) -> ReadWriteAdmin {
        if top_admin {
            return ReadWriteAdmin::full();
        }
        let mut merged = ReadWriteAdmin::default();
        for (pat, perm) in &self.repos {
            if glob_matches(pat, repo) {
                merged.merge_or(perm);
            }
        }
        merged
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        if caller_admin {
            return true;
        }
        if !requested
            .scopes
            .iter()
            .all(|s| self.scopes.iter().any(|held| held == s || held == "admin"))
        {
            return false;
        }
        requested.repos.iter().all(|(req_pat, req_perm)| {
            let mut merged = ReadWriteAdmin::default();
            for (pat, perm) in &self.repos {
                if pattern_covered_by(pat, req_pat, false) {
                    merged.merge_or(perm);
                }
            }
            merged.covers(req_perm)
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpAccess {
    #[serde(default)]
    pub orgs: BTreeMap<String, ReadWriteAdmin>,
    #[serde(default)]
    pub networks: BTreeMap<String, ReadWriteAdmin>,
}

impl WarpAccess {
    pub fn merge_or(&mut self, other: &Self) {
        for (pat, perm) in &other.orgs {
            self.orgs.entry(pat.clone()).or_default().merge_or(perm);
        }
        for (pat, perm) in &other.networks {
            self.networks.entry(pat.clone()).or_default().merge_or(perm);
        }
    }

    pub fn org_perms(&self, top_admin: bool, org: &str) -> ReadWriteAdmin {
        if top_admin {
            return ReadWriteAdmin::full();
        }
        let mut merged = ReadWriteAdmin::default();
        for (pat, perm) in &self.orgs {
            if glob_matches(pat, org) {
                merged.merge_or(perm);
            }
        }
        merged
    }

    pub fn network_perms(&self, top_admin: bool, network: &str) -> ReadWriteAdmin {
        if top_admin {
            return ReadWriteAdmin::full();
        }
        let mut merged = ReadWriteAdmin::default();
        for (pat, perm) in &self.networks {
            if glob_matches(pat, network) {
                merged.merge_or(perm);
            }
        }
        merged
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        if caller_admin {
            return true;
        }
        let orgs_ok = requested.orgs.iter().all(|(req_pat, req_perm)| {
            let mut merged = ReadWriteAdmin::default();
            for (pat, perm) in &self.orgs {
                if pattern_covered_by(pat, req_pat, false) {
                    merged.merge_or(perm);
                }
            }
            merged.covers(req_perm)
        });
        orgs_ok
            && requested.networks.iter().all(|(req_pat, req_perm)| {
                let mut merged = ReadWriteAdmin::default();
                for (pat, perm) in &self.networks {
                    if pattern_covered_by(pat, req_pat, false) {
                        merged.merge_or(perm);
                    }
                }
                merged.covers(req_perm)
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatePermission {
    UsersRead,
    UsersWrite,
    GroupsRead,
    GroupsWrite,
    PoliciesRead,
    PoliciesWrite,
    TokensRead,
    TokensWrite,
    TokensRevoke,
    Admin,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateAccess {
    #[serde(default)]
    pub users_read: bool,
    #[serde(default)]
    pub users_write: bool,
    #[serde(default)]
    pub groups_read: bool,
    #[serde(default)]
    pub groups_write: bool,
    #[serde(default)]
    pub policies_read: bool,
    #[serde(default)]
    pub policies_write: bool,
    #[serde(default)]
    pub tokens_read: bool,
    #[serde(default)]
    pub tokens_write: bool,
    #[serde(default)]
    pub tokens_revoke: bool,
    #[serde(default)]
    pub admin: bool,
}

impl GateAccess {
    pub fn merge_or(&mut self, other: &Self) {
        self.users_read |= other.users_read;
        self.users_write |= other.users_write;
        self.groups_read |= other.groups_read;
        self.groups_write |= other.groups_write;
        self.policies_read |= other.policies_read;
        self.policies_write |= other.policies_write;
        self.tokens_read |= other.tokens_read;
        self.tokens_write |= other.tokens_write;
        self.tokens_revoke |= other.tokens_revoke;
        self.admin |= other.admin;
    }

    pub fn allows(&self, top_admin: bool, perm: GatePermission) -> bool {
        if top_admin || self.admin {
            return true;
        }
        match perm {
            GatePermission::UsersRead => self.users_read || self.users_write,
            GatePermission::UsersWrite => self.users_write,
            GatePermission::GroupsRead => self.groups_read || self.groups_write,
            GatePermission::GroupsWrite => self.groups_write,
            GatePermission::PoliciesRead => self.policies_read || self.policies_write,
            GatePermission::PoliciesWrite => self.policies_write,
            GatePermission::TokensRead => self.tokens_read || self.tokens_write,
            GatePermission::TokensWrite => self.tokens_write,
            GatePermission::TokensRevoke => self.tokens_revoke || self.tokens_write,
            GatePermission::Admin => false,
        }
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        if caller_admin || self.admin {
            return true;
        }
        (!requested.admin)
            && (!requested.users_read || self.users_read || self.users_write)
            && (!requested.users_write || self.users_write)
            && (!requested.groups_read || self.groups_read || self.groups_write)
            && (!requested.groups_write || self.groups_write)
            && (!requested.policies_read || self.policies_read || self.policies_write)
            && (!requested.policies_write || self.policies_write)
            && (!requested.tokens_read || self.tokens_read || self.tokens_write)
            && (!requested.tokens_write || self.tokens_write)
            && (!requested.tokens_revoke || self.tokens_revoke || self.tokens_write)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServworksClaims {
    #[serde(default)]
    pub admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<BankAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cast: Option<CastAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silo: Option<SiloAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veco: Option<VecoAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warp: Option<WarpAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<GateAccess>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl ServworksClaims {
    pub fn merge_or(&mut self, other: &Self) {
        self.admin |= other.admin;
        if let Some(ref b) = other.bank {
            self.bank.get_or_insert_with(Default::default).merge_or(b);
        }
        if let Some(ref c) = other.cast {
            self.cast.get_or_insert_with(Default::default).merge_or(c);
        }
        if let Some(ref s) = other.silo {
            self.silo.get_or_insert_with(Default::default).merge_or(s);
        }
        if let Some(ref v) = other.veco {
            self.veco.get_or_insert_with(Default::default).merge_or(v);
        }
        if let Some(ref w) = other.warp {
            self.warp.get_or_insert_with(Default::default).merge_or(w);
        }
        if let Some(ref g) = other.gate {
            self.gate.get_or_insert_with(Default::default).merge_or(g);
        }
        for (k, v) in &other.extra {
            self.extra.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    pub fn gate_access(&self) -> GateAccess {
        self.gate.clone().unwrap_or_default()
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        let effective_admin = caller_admin || self.admin;
        if effective_admin {
            return true;
        }
        if requested.admin {
            return false;
        }
        if let Some(ref req_bank) = requested.bank
            && !self
                .bank
                .as_ref()
                .is_some_and(|b| b.is_subset_of(false, req_bank))
        {
            return false;
        }
        if let Some(ref req_cast) = requested.cast
            && !self
                .cast
                .as_ref()
                .is_some_and(|c| c.is_subset_of(false, req_cast))
        {
            return false;
        }
        if let Some(ref req_silo) = requested.silo
            && !self
                .silo
                .as_ref()
                .is_some_and(|s| s.is_subset_of(false, req_silo))
        {
            return false;
        }
        if let Some(ref req_veco) = requested.veco
            && !self
                .veco
                .as_ref()
                .is_some_and(|v| v.is_subset_of(false, req_veco))
        {
            return false;
        }
        if let Some(ref req_warp) = requested.warp
            && !self
                .warp
                .as_ref()
                .is_some_and(|w| w.is_subset_of(false, req_warp))
        {
            return false;
        }
        if let Some(ref req_gate) = requested.gate
            && !self.gate_access().is_subset_of(false, req_gate)
        {
            return false;
        }
        for (k, v) in &requested.extra {
            if self.extra.get(k) != Some(v) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(s) => s == expected,
            Self::Many(list) => list.iter().any(|s| s == expected),
        }
    }

    pub fn to_vec(&self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s.clone()],
            Self::Many(list) => list.clone(),
        }
    }
}
