//! A block that the EVM refuses at its end leaves the node as it was, in memory and on disk.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;

use action_wire::user::{ContainerMode, L1Action, SignedAction};
use node115_base::bucket_guard::BucketGuard;
use node115_db::db_hub::DbKind;

use super::*;

const NOW: u64 = 1_735_689_600_000;
const FULL: [u8; 20] = [7; 20];

thread_local! {
    static ACTION_IN: Cell<Option<EvmBlockKind>> = const { Cell::new(None) };
}

/// Without transactions in the pools no block makes a CoreWriter action, so a test gives one to a lane.
pub(super) fn with_action(kind: EvmBlockKind, mut output: evm::BlockOutput) -> evm::BlockOutput {
    if ACTION_IN.get() == Some(kind) {
        let action = evm::L1Effect::CoreWriterAction {
            tx_index: 0,
            context: [0; 32],
            user: [9; 20],
            version: 1,
            action_id: 6,
            payload: Vec::new(),
        };
        output.l1_effects.push(action);
    }
    output
}

/// Everything that a block can change: the head, the root, the hashes, the memory and the rows of
/// the three stores.
#[derive(Debug, PartialEq)]
struct Everything {
    head: (u64, u64, (u64, u64), [u8; 32]),
    root: [u8; 32],
    computed_root: [u8; 32],
    lt_hashes: LtHashes,
    evm_kvs: BTreeMap<Vec<u8>, Vec<u8>>,
    ledgers: Vec<u8>,
    evm: evm::EvmStateAdapter,
    evm_blocks: EvmBlockStore,
    results: Vec<ActionResult>,
    rows: Vec<Vec<(Vec<u8>, Option<Vec<u8>>)>>,
}

fn everything(engine: &NodeEngine) -> Everything {
    let stores = [&engine.evm_kv_store, &engine.exchange_kv_store, &engine.rpc_kv_store];
    let rows = stores.map(|store| {
        let store = store.as_ref().unwrap();
        let mut keys = store.keys(EVM_KV_FAMILY).unwrap();
        keys.sort();
        keys.into_iter().map(|key| (key.clone(), store.get(EVM_KV_FAMILY, &key).unwrap())).collect()
    });
    Everything {
        head: (engine.latest_height(), engine.latest_round(), engine.state_time, engine.blocks_digest),
        root: engine.abci_state_root,
        computed_root: engine.compute_state_root().unwrap(),
        lt_hashes: engine.lt_hashes.clone(),
        evm_kvs: engine.evm_kvs.clone(),
        ledgers: engine.ledgers.encode(),
        evm: engine.ledgers.evm.clone(),
        evm_blocks: engine.evm_blocks.clone(),
        results: engine.last_action_results.clone(),
        rows: rows.into(),
    }
}

fn block(height: u64, value: u8) -> NodeBlock {
    let body = L1Action::ClaimRewards {}.encode(ContainerMode::Map).unwrap();
    let mut signature = [1; 65];
    signature[64] = 27;
    let signed = SignedAction { signature, vault_address: None, action: &body, is_frontend: false, nonce: NOW, expires_after: None };
    let tx_payload = block_actions::encode_payload(NOW, &[signed]).unwrap();
    NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![(b"key".to_vec(), vec![value])] }
}

/// Which lanes are due, and whether the second row fails: the balance of `FULL` has no room for it.
fn state(due: [bool; 2], fails: bool) -> L1ToEvm {
    let guard = |due| BucketGuard { bucket_millis: 1_000, last_bucket: NOW / 1_000 - u64::from(due) };
    let row = |user| evm::system_transactions::NativeTransfer { wei: evm::U256::from_u64(3), user };
    L1ToEvm {
        enabled: true,
        native: if fails { vec![row([8; 20]), row(FULL)] } else { vec![row([8; 20])] },
        small_guard: guard(due[0]),
        big_guard: guard(due[1]),
        ..Default::default()
    }
}

const READER: [u8; 20] = [0xcc; 20];

/// A token whose contract asks `0x080c` for a token record, which hl-node does not have.
fn state_with_read(due: [bool; 2]) -> L1ToEvm {
    let row = evm::system_transactions::Erc20Transfer {
        wei: evm::U256::from_u64(1),
        token: 5,
        system_address: [5; 20],
        contract: READER,
        user: [8; 20],
        data: None,
    };
    L1ToEvm { erc20: vec![row], ..state(due, false) }
}

struct Failing;

impl ShardKvStore for Failing {
    fn get(&self, _: &str, _: &[u8]) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn keys(&self, _: &str) -> io::Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }
    fn write_batch(&mut self, _: &[DbWriteBatchOp]) -> io::Result<()> {
        Err(io::Error::other("no room"))
    }
}

#[test]
fn a_block_refused_by_the_evm_changes_nothing() {
    let dir = std::env::temp_dir().join(format!("hl-refused-evm-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    engine.install_evm_system_contracts();
    let mut supply = engine.evm_state_mut().account(&[0x22; 20]).cloned().unwrap_or_default();
    supply.balance = u128::MAX;
    engine.evm_state_mut().set_account(FULL, supply.clone());
    supply.balance = 1_000;
    engine.evm_state_mut().set_account([0x22; 20], supply);
    // STATICCALL with one word of zeros.
    let code = vec![0x5f, 0x5f, 0x60, 0x20, 0x5f, 0x61, 0x08, 0x0c, 0x5a, 0xfa, 0x00];
    engine.evm_state_mut().set_contract(READER, evm::keccak256(&code), code);
    engine.apply_block(block(1, 0)).unwrap();

    let (small, big) = (Some(EvmBlockKind::Small), Some(EvmBlockKind::Big));
    let cases = [
        ("a row fails, small block", state([true, false], true), None, "BalanceOverflow"),
        ("a row fails, big block", state([false, true], true), None, "BalanceOverflow"),
        ("an action, small block", state([true, false], false), small, "is not implemented"),
        ("an action, big block", state([false, true], false), big, "is not implemented"),
        ("only the second block fails", state([true, true], false), big, "is not implemented"),
        ("a read without an answer, small block", state_with_read([true, false]), None, "without an answer"),
        ("a read without an answer, big block", state_with_read([false, true]), None, "without an answer"),
        ("the store fails", state([true, true], false), None, "no room"),
    ];
    let mut changed = Vec::new();
    for (value, (name, state, action, reason)) in (1..).zip(cases) {
        engine.set_l1_to_evm(Some(state));
        let before = everything(&engine);
        ACTION_IN.set(action);
        let store = (reason == "no room").then(|| engine.evm_kv_store.replace(Box::new(Failing)).unwrap());
        let result = engine.apply_block(block(2, value));
        if store.is_some() {
            engine.evm_kv_store = store;
        }
        ACTION_IN.set(None);
        let error = result.expect_err(name).to_string();
        assert!(error.contains(reason), "{name}: {error}");
        let after = everything(&engine);
        for (part, same) in [
            ("head", before.head == after.head),
            ("root", before.root == after.root),
            ("computed root", before.computed_root == after.computed_root),
            ("lt_hashes", before.lt_hashes == after.lt_hashes),
            ("evm_kvs", before.evm_kvs == after.evm_kvs),
            ("ledgers", before.ledgers == after.ledgers),
            ("evm", before.evm == after.evm),
            ("evm_blocks", before.evm_blocks == after.evm_blocks),
            ("results", before.results == after.results),
            ("rows of evm", before.rows[0] == after.rows[0]),
            ("rows of exchange", before.rows[1] == after.rows[1]),
            ("rows of rpc", before.rows[2] == after.rows[2]),
        ] {
            if !same {
                changed.push(format!("{name}: {part}"));
            }
        }
    }
    assert!(changed.is_empty(), "changed by a refused block:\n{}", changed.join("\n"));

    // The same block then passes, and a node that never saw a refusal has the same state and rows.
    engine.set_l1_to_evm(Some(state([true, true], false)));
    let head = engine.evm_head();
    engine.apply_block(block(2, 9)).unwrap();
    assert_eq!(engine.evm_head(), head + 2);
    let both = everything(&engine);
    for number in [head + 1, head + 2] {
        let key = DbKind::EvmBlocks.prefixed_key(&number.to_be_bytes());
        assert!(both.rows[2].iter().any(|(k, _)| *k == key), "block {number} has no row");
    }
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    assert_eq!((engine.abci_state_root(), engine.evm_blocks.clone()), (both.root, both.evm_blocks));
    drop(engine);
    fs::remove_dir_all(&dir).unwrap();
}
