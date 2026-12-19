use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use node115_base::l1_map::L1Map;
use node_runtime::{
    Chain,
    home_node::HomeNodeState,
    peer_sync::{ExecutionProjection, NvStakeSnapshot, PeerIpSource, PeerRules},
};

#[test]
fn computed_ips_skips_selected_signers_missing_from_ip_by_key() {
    let key1 = [0x01; 20];
    let key2 = [0x02; 20];
    let signer1 = [0x11; 20];
    let signer2 = [0x22; 20];

    let mut home = HomeNodeState::new(Chain::Testnet);
    home.signers.insert(key1, signer1);
    home.signers.insert(key2, signer2);

    let mut weights = BTreeMap::new();
    weights.insert(key1, 100);
    weights.insert(key2, 100);
    let current = NvStakeSnapshot {
        limit: None,
        weights,
        ..Default::default()
    };

    // Only key1 has an IP entry; key2 is absent from ip_by_key.
    let mut ip_by_key = BTreeMap::new();
    let ip1 = Ipv4Addr::new(192, 0, 2, 1);
    ip_by_key.insert(key1, ip1);

    let excluded = BTreeSet::new();
    let additional = BTreeSet::new();
    let self_delegations = BTreeMap::new();
    let allowed = L1Map::new();

    let projection = ExecutionProjection {
        local: None,
        candidates: &[],
        home: &home,
        excluded: &excluded,
        additional: &additional,
        state_word: 0,
        state_flag: 0,
    };
    let source = PeerIpSource {
        ip_by_key: &ip_by_key,
        current: &current,
        history: &[],
        minimum: 0,
        self_delegations: &self_delegations,
    };
    let rules = PeerRules {
        allowed: &allowed,
        pairs: &[],
    };

    let computed = projection.computed_ips(source, &rules);
    assert_eq!(computed.by_signer.len(), 1);
    assert_eq!(computed.by_signer.get(&signer1), Some(&ip1));
    assert_eq!(computed.by_signer.get(&signer2), None);
}
