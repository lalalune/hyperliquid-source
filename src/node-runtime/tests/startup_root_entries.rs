//! RE-012-node115-startup-root-entry-type. #115 keeps the selected root
//! list as four-byte `Ip(..)` entries from the status plan into the new
//! configuration. 0x2323340 copies `root_node_ips` with capacity equal to
//! length, and the validator collector's result is moved unchanged.
//! 0x2add838 makes the same exact-length copy for a stale checkpoint: it
//! writes (len, copy, len) from the +0xa8 length whatever capacity +0x98
//! holds, and reads that capacity only to release the source. 0x5645408
//! moves the explicit (cap, ptr, len) words unchanged. The model's
//! `Ipv4Addr` boundary must keep these allocation, order and duplicate
//! properties.
#![cfg(unix)]

use net_utils::{GossipStatus, Hardfork};
use node_runtime::gossip_config::{GossipStartup, RootNodeIp};
use node_runtime::{Chain, GossipConfigInner, LocalAbciCheckpoint, LocalStatusPlan};
use std::net::Ipv4Addr;
use std::time::Duration;

const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const ENTRIES: [RootNodeIp; 3] = [RootNodeIp::Ip(A), RootNodeIp::Ip(B), RootNodeIp::Ip(A)];
const HARDFORK: Hardfork = Hardfork {
    version: 1,
    round: 20,
};

/// Three entries with a repeated address in a buffer of capacity 7.
fn spare() -> Vec<Ipv4Addr> {
    let mut roots = Vec::with_capacity(7);
    roots.extend([A, B, A]);
    roots
}

fn checkpoint() -> LocalAbciCheckpoint {
    LocalAbciCheckpoint {
        height: 100,
        round: 5,
        hardfork_height: 0,
        hardfork: HARDFORK,
        scheduled_freeze_height: None,
    }
}

/// Every queried peer reports a height 20,000 ahead of the checkpoint
/// (`20_100 >= 100 + 20_000`), so the checkpoint is stale and the queried
/// list becomes the fixed configuration's roots.
fn stale_join(plan: &LocalStatusPlan) -> GossipConfigInner {
    let result = GossipStartup::resolve_join(
        Chain::Mainnet,
        plan,
        |_, _| {
            Ok(Some(GossipStatus {
                hardfork_height: 0,
                latest_height: 20_100,
                hardfork: HARDFORK,
                latest_consensus_round: Some(5),
            }))
        },
        |_| panic!("two distinct replies suffice"),
        || panic!("a stale checkpoint keeps the queried list"),
    );
    let Ok(Some(GossipStartup::Fixed(inner))) = result else {
        panic!("a stale checkpoint selects the fixed configuration")
    };
    inner
}

#[test]
fn explicit_roots_move_into_the_configuration_unchanged() {
    for chain in [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet] {
        let roots = spare();
        let buffer = roots.as_ptr() as usize;
        let inner = GossipConfigInner::default_for_chain(chain, roots).unwrap();
        assert_eq!(inner.root_node_ips.as_ptr() as usize, buffer);
        assert_eq!(inner.root_node_ips.capacity(), 7);
        assert_eq!(inner.root_node_ips, ENTRIES);

        // An explicit vector is taken before the override file is examined.
        let roots = spare();
        let buffer = roots.as_ptr() as usize;
        let resolved = GossipStartup::resolve(&std::env::temp_dir(), chain, Some(roots));
        let Ok(GossipStartup::Fixed(inner)) = resolved else {
            panic!("explicit roots select the fixed configuration")
        };
        assert_eq!(inner.root_node_ips.as_ptr() as usize, buffer);
        assert_eq!((inner.root_node_ips.capacity(), inner.chain), (7, chain));
        assert_eq!(inner.root_node_ips, ENTRIES);
    }
}

#[test]
fn root_arm_and_stale_handoff_make_exact_length_copies() {
    let roots = spare();
    let plan = checkpoint().prepare(Duration::from_secs(541), Some(roots.as_slice()), || {
        panic!("the root arm does not collect validators")
    });
    let LocalStatusPlan::Query { peers, local } = &plan else {
        panic!("an old checkpoint queries the roots")
    };
    assert!(!local.use_validator_ips);
    assert_eq!(
        (peers.as_slice(), peers.capacity()),
        ([A, B, A].as_slice(), 3)
    );
    assert_ne!(peers.as_ptr(), roots.as_ptr());

    // Both distinct peers report a height 20,000 ahead: a stale checkpoint.
    let inner = stale_join(&plan);
    assert_eq!(inner.root_node_ips, ENTRIES);
    assert_eq!(inner.root_node_ips.capacity(), 3);
    assert_ne!(
        inner.root_node_ips.as_ptr() as usize,
        peers.as_ptr() as usize
    );
}

#[test]
fn validator_lists_move_without_a_copy() {
    let validators = spare();
    let buffer = validators.as_ptr() as usize;
    let plan = checkpoint().prepare(Duration::ZERO, None, move || validators);
    let LocalStatusPlan::Query { peers, local } = &plan else {
        panic!("without roots the validators are queried")
    };
    assert!(local.use_validator_ips);
    assert_eq!((peers.as_ptr() as usize, peers.capacity()), (buffer, 7));

    // Fresh local state collects the validators again and moves them.
    let validators = spare();
    let buffer = validators.as_ptr() as usize;
    let result = GossipStartup::resolve_join(
        Chain::Testnet,
        &LocalStatusPlan::UseLocal,
        |_, _| panic!("no status query"),
        |_| panic!("no retry"),
        move || validators,
    );
    let Ok(Some(GossipStartup::Fixed(inner))) = result else {
        panic!("fresh local state selects the fixed configuration")
    };
    assert_eq!(inner.root_node_ips.as_ptr() as usize, buffer);
    assert_eq!(
        (inner.root_node_ips.capacity(), inner.root_node_ips),
        (7, ENTRIES.to_vec())
    );
}

#[test]
fn stale_validator_plan_is_copied_at_exact_length() {
    // The validator arm moves the collected vector, spare capacity and all,
    // into the +0x98 slot that 0x2add838 copies.
    let validators = spare();
    let buffer = validators.as_ptr() as usize;
    let plan = checkpoint().prepare(Duration::ZERO, None, move || validators);
    let LocalStatusPlan::Query { peers, local } = &plan else {
        panic!("without roots the validators are queried")
    };
    assert!(local.use_validator_ips);
    assert_eq!((peers.as_ptr() as usize, peers.capacity()), (buffer, 7));

    // The stale copy takes its capacity word from the length, not from the
    // source capacity, and lands in a new buffer.
    let inner = stale_join(&plan);
    assert_eq!(inner.root_node_ips, ENTRIES);
    assert_eq!(inner.root_node_ips.capacity(), 3);
    assert_ne!(inner.root_node_ips.as_ptr() as usize, buffer);
}
