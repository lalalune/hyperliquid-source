//! RE-011 #3918: the node #115 builders' per-block nonce record (`0x2dc89a0` / `0x4ddab60`) and the hand-off
//! of that record to the other lane's pool prune (`0x42114e0`). The interpreted vectors are
//! `research/work-items/RE-011-i3918-builder-nonce-prune/cases.tsv`; the prune rules come from
//! `research/work-items/RE-001-node115-evm-pool-prune`.

use evm::block_nonces::{pool_roles, EvmPool, EvmPools, IncludedNonces, PooledNonce};
use evm::{
    build_evm_block_and_apply_l1_effects, Address, EvmAccountRecord, EvmBlockKind, EvmStateAdapter,
    ExecutorConfig, HyperEvmBlockEnv, HyperEvmSpecId, Transaction, TxKind, U256,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Tx(u64, &'static str);

impl PooledNonce for Tx {
    fn nonce(&self) -> u64 {
        self.0
    }
}

fn kind(flag: &str) -> EvmBlockKind {
    if flag == "0" {
        EvmBlockKind::Small
    } else {
        EvmBlockKind::Big
    }
}

fn index(k: EvmBlockKind) -> &'static str {
    match k {
        EvmBlockKind::Small => "0",
        EvmBlockKind::Big => "1",
    }
}

#[test]
fn every_interpreted_block_matches_the_model() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-011-i3918-builder-nonce-prune/cases.tsv"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut rows = 0;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let (flag, taken, queue, pruned, handed, map, txs) = (f[1], f[3], f[4], f[5], f[6], f[8], f[9]);
        let roles = pool_roles(kind(flag));
        assert_eq!(index(roles.taken), taken, "{line}");
        assert_eq!(index(roles.taken), queue, "{line}");
        assert_eq!(index(roles.pruned), pruned, "{line}");
        assert_eq!(handed, "1", "{line}");
        let mut nonces = IncludedNonces::new();
        if txs != "-" {
            for t in txs.split(';') {
                let p: Vec<&str> = t.split(':').collect();
                let sender = u8::from_str_radix(p[0], 16).unwrap();
                nonces.record([sender; 20], p[2].parse().unwrap());
            }
        }
        let got: Vec<String> =
            nonces.as_map().iter().map(|(k, v)| format!("{:02x}={v}", k[0])).collect();
        let got = if got.is_empty() { "-".to_string() } else { got.join(" ") };
        assert_eq!(got, map, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 72);
}

fn pool(rows: &[(u8, &[(u64, &'static str)])], count: u64) -> EvmPool<Tx> {
    let mut p = EvmPool::default();
    for (s, txs) in rows {
        p.by_sender.insert([*s; 20], txs.iter().map(|&(n, t)| Tx(n, t)).collect());
    }
    p.count = count;
    p
}

fn nonces(pairs: &[(u8, u64)]) -> IncludedNonces {
    let mut n = IncludedNonces::new();
    for &(s, v) in pairs {
        n.record([s; 20], v);
    }
    n
}

#[test]
fn prune_keeps_only_strictly_higher_nonces() {
    let mut p = pool(&[(1, &[(7, "a"), (3, "b"), (5, "c"), (9, "d")]), (2, &[(0, "e")]), (3, &[(4, "f")])], 6);
    p.prune(&nonces(&[(1, 5), (2, 0), (4, 100)]));
    // Equal nonce removed, order of survivors kept, sender 2 emptied and dropped, absent sender 4 skipped.
    assert_eq!(p, pool(&[(1, &[(7, "a"), (9, "d")]), (3, &[(4, "f")])], 3));
}

#[test]
fn prune_extremes_and_saturating_count() {
    let mut p = pool(&[(1, &[(0, "a"), (1, "b")]), (2, &[(u64::MAX, "c")])], 1);
    p.prune(&nonces(&[(1, 0), (2, u64::MAX)]));
    // Limit zero drops nonce zero only; limit u64::MAX drops everything; count saturates at zero.
    assert_eq!(p, pool(&[(1, &[(1, "b")])], 0));
}

#[test]
fn a_block_takes_its_own_pool_and_prunes_the_other() {
    let mut pools: EvmPools<Tx> = EvmPools::default();
    pools.small = pool(&[(1, &[(4, "s4"), (5, "s5")])], 2);
    pools.big = pool(&[(1, &[(3, "b3"), (4, "b4"), (6, "b6")])], 3);
    let taken = pools.take_for_block(EvmBlockKind::Small);
    assert_eq!(taken, pool(&[(1, &[(4, "s4"), (5, "s5")])], 2));
    assert_eq!(pools.small, EvmPool::default());
    pools.prune_after_block(EvmBlockKind::Small, &nonces(&[(1, 5)]));
    assert_eq!(pools.big, pool(&[(1, &[(6, "b6")])], 1));

    let mut pools: EvmPools<Tx> = EvmPools::default();
    pools.small = pool(&[(2, &[(1, "s1")])], 1);
    pools.big = pool(&[(2, &[(1, "b1")])], 1);
    assert_eq!(pools.take_for_block(EvmBlockKind::Big), pool(&[(2, &[(1, "b1")])], 1));
    pools.prune_after_block(EvmBlockKind::Big, &nonces(&[(2, 1)]));
    assert_eq!(pools.small, EvmPool::default());
}

const ALICE: Address = [0xa1; 20];
const BOB: Address = [0xb2; 20];
const CAROL: Address = [0xc3; 20];
const REVERTER: Address = [0x5e; 20];

#[test]
fn the_executor_records_every_accepted_transaction() {
    let mut st = EvmStateAdapter::new();
    for a in [ALICE, BOB, CAROL] {
        st.set_account(a, EvmAccountRecord { nonce: 0, balance: 10u128.pow(24), code_hash: [0; 32] });
    }
    // PUSH1 0 PUSH1 0 REVERT
    let code = vec![0x60, 0x00, 0x60, 0x00, 0xfd];
    let hash = evm::keccak256(&code);
    st.insert_code(hash, code);
    st.set_account(REVERTER, EvmAccountRecord { nonce: 1, balance: 0, code_hash: hash });
    let gas = U256::from_u64(1_000_000_000);
    let call = |from, to, nonce| Transaction::legacy(from, TxKind::Call(to), nonce, U256::ZERO, vec![], 100_000, gas);
    let txs = [
        call(ALICE, BOB, 0),
        call(BOB, REVERTER, 0),     // reverts: still recorded
        call(ALICE, CAROL, 1),      // replaces Alice's 0
        call(CAROL, ALICE, 5),      // nonce too high: rejected, not recorded
    ];
    let mut effects = Vec::new();
    let out = build_evm_block_and_apply_l1_effects(
        &mut st,
        HyperEvmBlockEnv::build(100, 1_700_000_000, EvmBlockKind::Small, 0, HyperEvmSpecId::Prague, 0, 0, 0),
        ExecutorConfig::default(),
        &txs,
        None,
        &|_, _| false,
        &mut effects,
    )
    .unwrap();
    assert_eq!(out.receipts.len(), 3);
    assert_eq!(out.rejected.len(), 1);
    assert_eq!(out.receipts[1].1.exit, evm::ExitKind::Revert);
    assert_eq!(out.nonce_by_sender, nonces(&[(0xa1, 1), (0xb2, 0)]));
}
