//! Computed peer addresses in the execution-state publisher (0x5b2aa70).
use super::{ExecutionProjection, NvStakeSnapshot};
use crate::Chain;
use node115_base::l1_map::L1Map;
use node115_nested_certificate_decision::sigmap::Address;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

/// The IP at +0x38 and the signer at +0x3c belong to the same profile.
/// The caller supplies the IP column by raw profile key and the snapshots
/// in logical forward order, including rows with empty weights.
pub struct PeerIpSource<'a> {
    pub ip_by_key: &'a BTreeMap<Address, Ipv4Addr>,
    pub current: &'a NvStakeSnapshot,
    pub history: &'a [NvStakeSnapshot],
    pub minimum: u64,
    pub self_delegations: &'a BTreeMap<Address, u64>,
}

/// Logical contents of the 104-byte view at 0x5b2affd..0x5b2b02d.
#[derive(Clone, Debug, Default)]
pub struct ComputedIps {
    pub by_signer: L1Map<Address, Ipv4Addr>,
    pub excluded: BTreeSet<Address>,
    pub main_signers: BTreeSet<Address>,
    pub additional: BTreeSet<Address>,
}

// 0x4e06630 compares the two ordered iterators, even for mixed storage.
impl PartialEq for ComputedIps {
    fn eq(&self, other: &Self) -> bool {
        self.by_signer.len() == other.by_signer.len()
            && self.by_signer.iter().eq(other.by_signer.iter())
            && self.excluded == other.excluded
            && self.main_signers == other.main_signers
            && self.additional == other.additional
    }
}

impl Eq for ComputedIps {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallDecision {
    Allow,
    Block,
    Missing,
}

/// Rules read at +0x6c8 and the ordered private/public pairs at 0x64fdf90.
/// The bool is the stored byte, with true corresponding to an allow.
pub struct PeerRules<'a> {
    pub allowed: &'a L1Map<Ipv4Addr, bool>,
    pub pairs: &'a [(Ipv4Addr, Ipv4Addr)],
}

impl PeerRules<'_> {
    fn public_for(pairs: &[(Ipv4Addr, Ipv4Addr)], ip: Ipv4Addr) -> Option<Ipv4Addr> {
        pairs.iter().find_map(|&(a, b)| (a == ip).then_some(b))
    }

    // 0x5ab7c96. Only the three private IPv4 ranges select the private arm.
    fn translate(pairs: &[(Ipv4Addr, Ipv4Addr)], ip: Ipv4Addr, local_main: bool) -> Ipv4Addr {
        match (local_main, ip.is_private()) {
            (true, false) => pairs.iter().find_map(|&(a, b)| (b == ip).then_some(a)),
            (false, true) => Self::public_for(pairs, ip),
            _ => None,
        }
        .unwrap_or(ip)
    }

    /// 0x4d56a00 checks the original address first. Only a missing
    /// private address can use its public counterpart as a fallback.
    pub fn decision(&self, ip: Ipv4Addr) -> FirewallDecision {
        let direct = self.allowed.get(&ip);
        let result = direct.or_else(|| {
            if !ip.is_private() {
                return None;
            }
            self.allowed.get(&Self::public_for(self.pairs, ip)?)
        });
        match result {
            Some(true) => FirewallDecision::Allow,
            Some(false) => FirewallDecision::Block,
            None => FirewallDecision::Missing,
        }
    }
}

impl ExecutionProjection<'_> {
    /// Build the candidate before the firewall query. The four main keys
    /// determine address translation. The history also uses the fifth
    /// Mainnet key when projecting the raw stakes.
    pub fn computed_ips(&self, source: PeerIpSource<'_>, rules: &PeerRules<'_>) -> ComputedIps {
        self.build_ips(source, rules.pairs)
    }

    pub(super) fn build_ips(
        &self,
        source: PeerIpSource<'_>,
        pairs: &[(Ipv4Addr, Ipv4Addr)],
    ) -> ComputedIps {
        let main_signers = self.home.main_signers();
        let local_main = self.local.is_some_and(|k| main_signers.contains(&k));
        let mut selected = BTreeSet::new();
        // 0x543d240 consumes a history slot even for an empty payload.
        for snapshot in std::iter::once(source.current).chain(source.history.iter().rev().take(2)) {
            selected.extend(
                snapshot
                    .project_weights(self.home, source.minimum, source.self_delegations)
                    .into_keys(),
            );
        }
        let mut by_signer = L1Map::new();
        for (key, &signer) in &self.home.signers {
            if selected.contains(&signer) {
                let Some(&ip) = source.ip_by_key.get(key) else {
                    continue;
                };
                by_signer.insert(signer, PeerRules::translate(pairs, ip, local_main));
            }
        }
        ComputedIps {
            by_signer,
            main_signers,
            excluded: self.excluded.clone(),
            additional: self.additional.clone(),
        }
    }
}

impl ComputedIps {
    /// 0x5b2b150. Rebuild only the address map. Return the entries for
    /// the optional report when the native logging path would run.
    pub fn filter(
        &mut self,
        chain: Chain,
        rules: &PeerRules<'_>,
        report: bool,
    ) -> Option<Vec<(Address, Ipv4Addr)>> {
        self.filter_with(chain, report, |ip| rules.decision(ip))
    }

    pub(super) fn filter_with(
        &mut self,
        chain: Chain,
        report: bool,
        mut decision: impl FnMut(Ipv4Addr) -> FirewallDecision,
    ) -> Option<Vec<(Address, Ipv4Addr)>> {
        let mut kept = L1Map::new();
        let mut missing = Vec::new();
        for (&key, &ip) in &self.by_signer {
            match decision(ip) {
                FirewallDecision::Allow => {}
                FirewallDecision::Block => continue,
                FirewallDecision::Missing if chain == Chain::Mainnet => {
                    if report {
                        missing.push((key, ip));
                    }
                    continue;
                }
                FirewallDecision::Missing => {}
            }
            kept.insert(key, ip);
        }
        self.by_signer = kept;
        (!missing.is_empty()).then_some(missing)
    }
}
