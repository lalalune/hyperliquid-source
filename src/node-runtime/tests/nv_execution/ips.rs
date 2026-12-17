use super::publisher::address;
use node_runtime::{
    Chain,
    home_node::HomeNodeState,
    peer_sync::{
        ComputedIps, ExecutionProjection, FirewallDecision, NvStakeSnapshot, PeerIpSource,
        PeerRules,
    },
};
use node115_base::l1_map::L1Map;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr as Ip,
};

type Address = [u8; 20];
type Snapshot = (Option<u64>, Vec<(String, u64)>);
type Rows = Vec<(String, Ip)>;
type View = (Rows, Vec<u64>, Vec<String>, Vec<u64>);
type Input = (
    usize,
    Option<String>,
    Vec<(String, String, Ip)>,
    Option<usize>,
    Snapshot,
    Vec<Snapshot>,
    usize,
    Vec<u64>,
    Vec<u64>,
    Vec<(Ip, Ip)>,
    Vec<(Ip, u8)>,
    Option<usize>,
    bool,
);
type Output = (View, View, Vec<Ip>, Vec<u8>, Rows, Option<Rows>);
const CASES: &str =
    include_str!("../../../../research/work-items/RE-012-node115-gossip-computed-ips/cases.jsonl");

fn stake((limit, items): Snapshot) -> NvStakeSnapshot {
    NvStakeSnapshot {
        limit,
        weights: items.into_iter().map(|(k, v)| (address(&k), v)).collect(),
        ..Default::default()
    }
}

fn keys(values: Vec<u64>) -> BTreeSet<Address> {
    values
        .into_iter()
        .map(|v| {
            let mut k = [0; 20];
            k[12..].copy_from_slice(&v.to_be_bytes());
            k
        })
        .collect()
}

fn rows(items: Rows) -> Vec<(Address, Ip)> {
    items.into_iter().map(|(k, ip)| (address(&k), ip)).collect()
}

fn check(actual: &ComputedIps, (map, excluded, main, extra): View) {
    assert_eq!(actual.by_signer.is_large(), map.len() > 64);
    assert_eq!(
        actual
            .by_signer
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect::<Vec<_>>(),
        rows(map)
    );
    assert_eq!(actual.excluded, keys(excluded));
    assert_eq!(
        actual.main_signers,
        main.iter().map(|k| address(k)).collect()
    );
    assert_eq!(actual.additional, keys(extra));
}

#[path = "refresh.rs"]
mod refresh;

#[test]
fn ip_candidates_decisions_and_reports_match_native_calls() {
    let mut count = 0;
    for line in CASES.lines() {
        let (
            (
                tag,
                local,
                entries,
                _,
                current,
                history,
                _,
                excluded,
                other,
                pairs,
                table,
                head,
                report,
            ),
            (candidate, filtered, query, answers, missing, notice),
        ): (Input, Output) = serde_json::from_str(line).unwrap();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][tag];
        let mut home = HomeNodeState::new(chain);
        let mut ip_by_key = BTreeMap::new();
        for (key, signer, ip) in entries {
            home.signers.insert(address(&key), address(&signer));
            ip_by_key.insert(address(&key), ip);
        }
        let table: BTreeMap<_, _> = table.into_iter().map(|(ip, v)| (ip, v == 1)).collect();
        let allowed = if head.is_none() || table.len() > 64 {
            L1Map::Large(table)
        } else {
            L1Map::Small(table.into_iter().collect())
        };
        let rules = PeerRules {
            allowed: &allowed,
            pairs: &pairs,
        };
        let projection = ExecutionProjection {
            local: local.as_deref().map(address),
            candidates: &[],
            home: &home,
            excluded: &keys(excluded),
            additional: &keys(other),
            state_word: 0,
            state_flag: 0,
        };
        let mut view = projection.computed_ips(
            PeerIpSource {
                ip_by_key: &ip_by_key,
                current: &stake(current),
                history: &history.into_iter().map(stake).collect::<Vec<_>>(),
                minimum: 0,
                self_delegations: &BTreeMap::new(),
            },
            &rules,
        );
        check(&view, candidate);
        assert_eq!(view.by_signer.len(), query.len());
        assert_eq!(answers.len(), query.len());
        let mut absent = Vec::new();
        for (((&signer, &ip), arg), answer) in view.by_signer.iter().zip(query).zip(answers) {
            assert_eq!(ip, arg);
            let decision = rules.decision(ip);
            assert_eq!(
                decision,
                [
                    FirewallDecision::Allow,
                    FirewallDecision::Block,
                    FirewallDecision::Missing
                ][answer as usize]
            );
            if decision == FirewallDecision::Missing {
                absent.push((signer, ip));
            }
            count += 1;
        }
        assert_eq!(absent, rows(missing));
        assert_eq!(view.filter(chain, &rules, report), notice.map(rows));
        check(&view, filtered);
    }
    assert_eq!(count, 1795);
}
