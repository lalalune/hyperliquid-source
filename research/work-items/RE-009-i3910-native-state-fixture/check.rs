//! Standalone offline reader using only the test's Rust dependencies.
#[path = "src/hl-node/tests/native_state/fixture.rs"]
mod fixture;

use fixture::*;
use hl_node::checkpoint_root::{
    Node115RootReport, evm_db_lt_hashes::rebuild_evm_lt_hashes_from_kv,
};
use node_runtime::Chain;
use node115_abci::{
    abci_hash::{CaptureSlot, ReductionNode},
    lt_hash::LtHashes,
    state::{named_checkpoint_typed::decode_named_checkpoint, state_file::read_state_file},
};
use node115_db::{db_home::DbHome, rocks_db::RocksDbShard::EvmState};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use std::{fmt::Write as _, fs, path::Path};

fn paired(dir: &Path, include_row: bool) -> LtHashes {
    let home = DbHome::new(dir).unwrap();
    let path = home.checkpoint_dir_for_height(HEIGHT);
    let mut store = NativeShardKvStore::open_evm_receipt(&home, HEIGHT).unwrap();
    let rows: Vec<_> = include_row.then(row).into_iter().collect();
    if include_row {
        store.put_page(rows.clone()).unwrap();
    }
    store.compact_all();
    drop(store);
    assert!(home.find_checkpoint_at(HEIGHT).is_none());
    fs::write(EvmState.checkpoint_complete_marker_path(&path), b"").unwrap();
    assert!(home.find_checkpoint_at(HEIGHT + 1).is_none());
    let selected = home.find_checkpoint_at(HEIGHT).unwrap();
    assert_eq!(selected.path, path);
    assert_eq!(selected.height, HEIGHT);
    assert!(!home.lt_hashes_path(HEIGHT).exists());
    let mut seen = vec![];
    NativeShardKvStore::visit_evm_receipt(&home, selected.height, |key, value| {
        seen.push((key.to_vec(), value.to_vec()));
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, rows);
    let db = NativeShardKvStore::open(&selected.path, EvmState).unwrap();
    let hashes = rebuild_evm_lt_hashes_from_kv(&db).unwrap();
    let account = &hashes.accounts_hash;
    assert_eq!(account.n_elements, u64::from(include_row));
    assert_eq!(account.n_bytes, 92 * account.n_elements);
    assert_eq!(hashes.contracts_hash, Default::default());
    assert_eq!(hashes.storage_hash, Default::default());
    println!(
        "height={} EvmState rows={} account_bytes={} account_checksum={}",
        selected.height,
        seen.len(),
        account.n_bytes,
        hex(&account.checksum())
    );
    hashes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

fn project(blob: &[u8], round: u64, hashes: &LtHashes) -> Node115RootReport {
    let named = decode_named_checkpoint(blob).unwrap();
    assert_eq!(named.locus.ctx.height, HEIGHT);
    assert_eq!(named.locus.ctx.round, round);
    assert_eq!(Chain::from(named.locus.chn), CHAIN);
    assert_eq!(named.encode().unwrap(), blob);
    let frame = read_state_file(blob).unwrap();
    assert_eq!(Chain::from(frame.chain().unwrap()), CHAIN);
    let bare = Node115RootReport::from_state_file_extended(&frame).unwrap();
    assert_eq!(
        bare.missing_slots().map(|s| s.index).collect::<Vec<_>>(),
        [31]
    );
    assert!(bare.compute_state_root().is_err());
    let report =
        Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&frame, Some(hashes))
            .unwrap();
    assert_eq!(report.height(), HEIGHT);
    assert_eq!(report.slots().len(), 59);
    assert_eq!(report.locus_children().len(), 16);
    assert_eq!(report.missing_slots().count(), 0);
    assert_eq!(report.missing_locus_children().count(), 0);
    for (unpaired, paired) in bare.slots().zip(report.slots()) {
        if paired.index != 31 {
            assert_eq!(unpaired, paired);
        }
    }
    report
}

// Record the shape and immutable leaf digests only. Do not export either expected root,
// Locus context (including both clocks and the varying round), chain or LtHash triple.
fn common(report: &Node115RootReport) -> String {
    fn walk(out: &mut String, path: &str, node: &ReductionNode) {
        if matches!(path, "0.0" | "0.5" | "31.0.0") {
            writeln!(out, "{path} ?").unwrap();
            return;
        }
        match node {
            ReductionNode::Leaf(hash) => writeln!(out, "{path} {}", hex(hash)).unwrap(),
            ReductionNode::Nested(rows) => {
                writeln!(out, "{path} +").unwrap();
                for child in rows {
                    walk(out, &format!("{path}.{}", child.index), &child.value);
                }
            }
        }
    }
    let mut out = String::new();
    for slot in report.slots() {
        match slot.capture.unwrap() {
            CaptureSlot::Value(node) => walk(&mut out, &slot.index.to_string(), node),
            other => writeln!(out, "{} {other:?}", slot.index).unwrap(),
        }
    }
    out
}

fn main() {
    let mut expected = BLOB.to_vec();
    assert_eq!(expected[0x5e], 15);
    expected[0x5e] = 16;
    assert_eq!(expected, changed_blob());
    assert_eq!(BLOB.len(), 36_144);
    assert_eq!(row(), ([b"Ea".as_slice(), &[9; 20]].concat(), vec![0x80]));
    let dir = std::env::temp_dir().join(format!("test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let empty = paired(&dir.join("zero"), false);
    let without = project(BLOB, 15, &empty);
    let base = common(&without);
    fs::write("common.txt", &base).unwrap();
    let hashes = paired(&dir.join("one"), true);
    let paired = project(BLOB, 15, &hashes);
    let mutated = project(&changed_blob(), 16, &hashes);
    assert_eq!(common(&paired), base);
    assert_eq!(common(&mutated), base);
    let changes = |a: &Node115RootReport, b: &Node115RootReport| {
        a.slots()
            .zip(b.slots())
            .filter_map(|(x, y)| (x != y).then_some(x.index))
            .collect::<Vec<_>>()
    };
    assert_eq!(changes(&without, &paired), [31]);
    assert_eq!(changes(&paired, &mutated), [0]);
    assert_eq!(
        paired
            .locus_children()
            .zip(mutated.locus_children())
            .filter_map(|(x, y)| (x != y).then_some(x.index))
            .collect::<Vec<_>>(),
        [0]
    );
    println!(
        "Testnet height={HEIGHT} slots=59/59 Locus=16/16 unpaired_missing=[31] Ea_delta=[31] round_delta=[0.0] shared_projection_lines={}",
        base.lines().count()
    );
    if std::env::args().nth(1).is_none() {
        use node115_abci::abci_hash::{encode_reduction_tree, reduce_top_level_capture};
        let zero_changed = project(&changed_blob(), 16, &empty);
        assert_eq!(common(&zero_changed), base);
        const EMPTY_CHANGED_ROOT: [u8; 32] = [
            0xdd, 0xca, 0xf9, 0x4d, 0xf4, 0xad, 0xb4, 0xb9, 0x2e, 0x6c, 0x88, 0x23, 0x49, 0xa9,
            0x7f, 0xe4, 0x83, 0x13, 0x9d, 0x20, 0x05, 0xda, 0x57, 0x62, 0x15, 0xbe, 0xf1, 0xcd,
            0xfa, 0x30, 0x91, 0x5d,
        ];
        for (name, report, expected) in [
            ("ROOT", &paired, ROOT),
            ("CHANGED_ROOT", &mutated, CHANGED_ROOT),
            ("EMPTY_ROOT", &without, EMPTY_ROOT),
            ("EMPTY_CHANGED_ROOT", &zero_changed, EMPTY_CHANGED_ROOT),
        ] {
            let root = report.compute_state_root().unwrap();
            assert_eq!(root, expected);
            println!("{name} root={}", hex(&root));
            let slots: Vec<_> = report.slots().map(|s| s.capture.unwrap().clone()).collect();
            let rows = reduce_top_level_capture(slots.try_into().unwrap());
            fs::write(format!("{name}.mp"), encode_reduction_tree(&rows).unwrap()).unwrap();
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
