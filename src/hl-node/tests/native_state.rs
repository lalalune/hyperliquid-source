//! #115 0x5646a09..0x5646cad. Offline framed stream and native, private DBs.
#![cfg(target_os = "linux")]

#[path = "native_state/fixture.rs"]
mod fixture;

use bincode_fork::ByteVec;
use fixture::{BLOB, CHAIN, CHANGED_ROOT, EMPTY_ROOT, HEIGHT, ROOT, changed_blob, row};
use hl_node::{
    checkpoint_root::evm_db_lt_hashes::read_lt_hashes_sidecar,
    cli::{CheckpointHandoff, NativeNamedState},
};
use net_utils::{AbciStreamGreeting, EvmKvsMsg, GreetingHash, write_bincode_frame};
use node_runtime::{
    Chain, GossipConfigInner, NodeError, RestoredGossipState, StateQuorum,
    gossip_config::RootNodeIp,
};
use node115_abci::abci_hash::compute_linked_l1_digest;
use node115_db::{
    db_home::{COPY_HEIGHT_FILE, DbHome},
    rocks_db::{RocksDbShard::EvmState, ShardKvStore},
};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use std::{
    fs,
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let n = ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("native-state-{}-{n}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn root(&self) -> PathBuf {
        self.0.join("join")
    }

    fn receipt(&self) -> PathBuf {
        self.root().join("incoming/checkpoint/14")
    }

    fn live(&self) -> PathBuf {
        self.root().join("live")
    }

    fn backup(&self) -> PathBuf {
        self.live().join("checkpoint/14")
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Peer {
    reply: io::Cursor<Vec<u8>>,
    request: Vec<u8>,
}

impl Read for Peer {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        assert_eq!(self.request, [0, 0, 0, 3, 0, 1, 0, 0]);
        self.reply.read(bytes)
    }
}

impl Write for Peer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.request.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Account,
    Empty,
    Interrupted,
    BadLink,
}

type Join = Result<RestoredGossipState<NativeNamedState>, NodeError>;

fn join(root: &Path, blob: &[u8], height: u64, digest: [u8; 32], chain: Chain, page: Page) -> Join {
    let mut first = compute_linked_l1_digest(blob, &digest);
    if page == Page::BadLink {
        first[31] ^= 1;
    }
    let greeting = AbciStreamGreeting::Kind0 {
        blob: ByteVec(blob.to_vec()),
        height,
        hash: Box::new(GreetingHash::Maps {
            first,
            left: vec![],
            right: vec![],
            last: digest,
        }),
    };
    let mut bytes = Vec::new();
    write_bincode_frame(&mut bytes, greeting, 4001).unwrap();
    if page != Page::Empty {
        let (key, value) = row();
        let rows = EvmKvsMsg::Batch(vec![(ByteVec(key), ByteVec(value))]);
        write_bincode_frame(&mut bytes, rows, 4001).unwrap();
    }
    if page != Page::Interrupted {
        write_bincode_frame(&mut bytes, EvmKvsMsg::Done, 4001).unwrap();
    }
    let mut peer = Peer {
        reply: io::Cursor::new(bytes),
        request: vec![],
    };
    let handoff = CheckpointHandoff::Missing(GossipConfigInner {
        root_node_ips: vec![RootNodeIp::Ip(Ipv4Addr::new(192, 0, 2, 9))],
        try_new_peers: false,
        chain,
        reserved_peer_ips: Default::default(),
        n_gossip_peers: None,
        split_client_blocks: true,
    });
    handoff
        .catch_up_peers()
        .unwrap()
        .restore_named_state_native(
            || 0,
            |_, _| Ok(&mut peer),
            |vote, gate| {
                assert_eq!((vote.height, vote.l1_hash), (height, first));
                matches!(gate, StateQuorum::Maps { .. })
            },
            root,
        )
        .unwrap()
}

fn check_reopen(dir: &Path) {
    let db = NativeShardKvStore::open(dir, EvmState).unwrap();
    let (key, value) = row();
    assert_eq!(db.get("default", &key).unwrap(), Some(value));
}

#[test]
fn typed_frame_live_hub_original_sidecar_and_backup_share_the_admitted_height() {
    let tree = Tree::new();
    let joined = join(&tree.root(), BLOB, HEIGHT, ROOT, CHAIN, Page::Account).unwrap();
    assert_eq!((joined.height, joined.evm_bytes), (HEIGHT, 55));
    assert_eq!(joined.serialized_state.0, BLOB);
    let named = &joined.state.named;
    let state = &joined.state.evm;
    assert_eq!(named.encode().unwrap(), BLOB);
    assert_eq!(named.locus.ctx.height, HEIGHT);
    assert_eq!(Chain::from(named.locus.chn), CHAIN);
    assert_eq!(state.selected.path, tree.receipt());
    assert_eq!(state.selected.height, HEIGHT);
    assert_eq!(state.live_home(), tree.live());
    assert!(state.writes.height.is_ok());
    assert!(matches!(state.writes.marker, Some(Ok(()))));
    assert!(state.sidecar.is_ok());
    assert_eq!(fs::read(tree.live().join(COPY_HEIGHT_FILE)).unwrap(), b"14");
    assert_eq!(state.scan_prefix(b"Ea").unwrap(), [row()]);
    assert_eq!(state.hashes().accounts_hash.n_elements, 1);
    assert_eq!(
        read_lt_hashes_sidecar(&tree.receipt()).unwrap(),
        *state.hashes()
    );
    // Publication precedes hash rebuild. No sidecar existed at backup time.
    assert!(!tree.live().join("lt_hashes.json").exists());
    assert!(!tree.backup().join("lt_hashes.json").exists());
    for dir in [tree.receipt(), tree.backup()] {
        assert!(EvmState.checkpoint_complete_marker_path(&dir).is_file());
        assert!(!dir.join("CHECKPOINT_COMPLETE").exists());
        assert!(dir.join("EvmState/CURRENT").is_file());
    }
    let backup = DbHome::new(&tree.live())
        .unwrap()
        .find_checkpoint_at(HEIGHT)
        .unwrap();
    assert_eq!(backup.path, tree.backup());
    let table = fs::read_dir(tree.receipt().join("EvmState"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .find(|name| name.as_encoded_bytes().ends_with(b".sst"))
        .unwrap();
    let inode = |dir: PathBuf| {
        fs::metadata(dir.join("EvmState").join(&table))
            .unwrap()
            .ino()
    };
    assert_eq!(inode(tree.receipt()), inode(tree.backup()));
    assert_eq!(inode(tree.receipt()), inode(tree.live()));
    drop(joined);
    check_reopen(&tree.live());
    check_reopen(&tree.backup());
}

#[test]
fn accepted_round_change_and_empty_evm_have_their_own_roots() {
    for (blob, digest, page, count) in [
        (changed_blob(), CHANGED_ROOT, Page::Account, 1),
        (BLOB.to_vec(), EMPTY_ROOT, Page::Empty, 0),
    ] {
        let tree = Tree::new();
        let joined = join(&tree.root(), &blob, HEIGHT, digest, CHAIN, page).unwrap();
        assert_eq!(joined.state.named.encode().unwrap(), blob);
        assert_eq!(joined.state.evm.hashes().accounts_hash.n_elements, count);
    }
}

#[test]
fn valid_links_cannot_substitute_the_state_or_evm_capture() {
    for (blob, page, computed) in [
        (changed_blob(), Page::Account, CHANGED_ROOT),
        (BLOB.to_vec(), Page::Empty, EMPTY_ROOT),
    ] {
        let tree = Tree::new();
        let result = join(&tree.root(), &blob, HEIGHT, ROOT, CHAIN, page);
        assert_eq!(
            result.err(),
            Some(NodeError::AbciDigestMismatch {
                computed,
                quorum: ROOT
            })
        );
        assert!(!tree.receipt().exists());
        assert!(tree.backup().join("EvmState/CURRENT").is_file());
        let db = NativeShardKvStore::open(&tree.live(), EvmState).unwrap();
        assert_eq!(
            db.scan_prefix(b"Ea").unwrap().len(),
            usize::from(page == Page::Account)
        );
    }
}

#[test]
fn wrong_chain_follows_build_and_precedes_wrong_digest() {
    let tree = Tree::new();
    let result = join(
        &tree.root(),
        BLOB,
        HEIGHT,
        [0; 32],
        Chain::Mainnet,
        Page::Account,
    );
    assert_eq!(result.err(), Some(NodeError::Chain));
    assert!(!tree.receipt().exists());
    assert!(tree.backup().join("CHECKPOINT_COMPLETE_EVMSTATE").is_file());
    check_reopen(&tree.live());
}

#[test]
fn page_decode_and_height_failures_leave_no_live_shard() {
    let t = Tree::new();
    let result = join(&t.root(), &[0xc1], HEIGHT, ROOT, CHAIN, Page::Interrupted);
    assert!(matches!(result, Err(NodeError::EvmKvsRead(_))));
    assert!(!t.live().exists() && !t.receipt().exists());
    let t = Tree::new();
    let result = join(&t.root(), &[0xc1], HEIGHT, ROOT, CHAIN, Page::Account);
    assert!(matches!(result, Err(NodeError::AbciStateDeserialize(_))));
    assert!(!t.live().exists() && !t.receipt().exists());
    let t = Tree::new();
    let result = join(&t.root(), BLOB, HEIGHT + 1, ROOT, CHAIN, Page::Account);
    assert_eq!(
        result.err(),
        Some(NodeError::L1HashHeightMismatch {
            expected: 15,
            found: 14
        })
    );
    assert!(!t.live().exists() && !t.root().join("incoming/checkpoint/15").exists());
}

#[test]
fn linked_hash_precedes_preparation_and_preexisting_paths_are_never_replaced() {
    let tree = Tree::new();
    let result = join(&tree.root(), BLOB, HEIGHT, ROOT, CHAIN, Page::BadLink);
    assert!(matches!(result, Err(NodeError::L1HashMismatch { .. })));
    assert!(!tree.root().exists());
    fs::create_dir_all(tree.receipt()).unwrap();
    fs::write(tree.receipt().join("keep"), b"unrelated").unwrap();
    let result = join(&tree.root(), BLOB, HEIGHT, ROOT, CHAIN, Page::Account);
    assert!(matches!(result, Err(NodeError::EvmKvsRead(_))));
    assert_eq!(fs::read(tree.receipt().join("keep")).unwrap(), b"unrelated");
    assert!(!tree.live().exists());
}

#[test]
fn automatic_save_gates_only_the_shard_and_explicit_save_replaces_it() {
    let tree = Tree::new();
    let joined = join(&tree.root(), BLOB, HEIGHT, ROOT, CHAIN, Page::Account).unwrap();
    let evm = &joined.state.evm;
    let dir = tree.backup();
    let marker = EvmState.checkpoint_complete_marker_path(&dir);
    fs::write(&marker, b"already complete").unwrap();
    let keep = dir.join("EvmState/stale");
    fs::write(&keep, b"unchanged").unwrap();
    let sidecar = dir.join("lt_hashes.json");
    fs::write(&sidecar, b"invalid").unwrap();
    let witness = dir.join("prior");
    fs::hard_link(&sidecar, &witness).unwrap();
    let saved = evm.save(HEIGHT, None).unwrap();
    assert_eq!(saved.snapshot.directory, dir);
    assert!(saved.snapshot.marker.is_none());
    saved.sidecar.unwrap();
    assert_eq!(fs::read(&keep).unwrap(), b"unchanged");
    assert_eq!(&read_lt_hashes_sidecar(&dir).unwrap(), evm.hashes());
    // 0x15024a0 moves a staged file. An in-place write would change both.
    assert_eq!(fs::read(&witness).unwrap(), b"invalid");
    assert_ne!(
        fs::metadata(&witness).unwrap().ino(),
        fs::metadata(&sidecar).unwrap().ino()
    );

    let supplied = evm.save(HEIGHT + 1, Some(&dir)).unwrap();
    supplied.sidecar.unwrap();
    assert_eq!(supplied.snapshot.directory, dir);
    assert!(!keep.exists());
    assert_eq!(fs::read(&marker).unwrap(), b"already complete");
    assert_eq!(&read_lt_hashes_sidecar(&dir).unwrap(), evm.hashes());
    assert!(!dir.join("15").exists());
    check_reopen(&dir);
    assert!(evm.save(HEIGHT, Some(&tree.live())).is_err());
    assert_eq!(evm.scan_prefix(b"Ea").unwrap(), [row()]);
}

#[test]
fn exact_height_reopens_in_mode_zero_and_leaves_the_live_owner_usable() {
    let tree = Tree::new();
    let joined = join(&tree.root(), BLOB, HEIGHT, ROOT, CHAIN, Page::Account).unwrap();
    let evm = &joined.state.evm;
    let newer = evm.save(101, None).unwrap();
    assert!(matches!(newer.snapshot.marker, Some(Ok(()))));
    newer.sidecar.unwrap();
    let dest = tree.0.join("reopened");
    let copy = evm.save_and_reopen(27, &dest).unwrap();
    assert_eq!(copy.selected.height, 27);
    assert_eq!(copy.selected.path, tree.live().join("checkpoint/27"));
    assert_eq!(copy.live_home(), dest);
    assert_eq!(copy.hashes(), evm.hashes());
    assert_eq!(copy.scan_prefix(b"Ea").unwrap(), [row()]);
    assert_eq!(fs::read(dest.join(COPY_HEIGHT_FILE)).unwrap(), b"27");
    assert!(copy.writes.marker.is_none());
    assert!(copy.writes.height.is_ok() && copy.sidecar.is_ok());
    assert!(!dest.join("checkpoint").exists());
    assert!(!dest.join("lt_hashes.json").exists());
    assert!(evm.save_and_reopen(28, &dest).is_err());
    assert!(!tree.live().join("checkpoint/28").exists());
    drop(copy);
    check_reopen(&dest);
    assert_eq!(evm.scan_prefix(b"Ea").unwrap(), [row()]);
}

#[test]
fn valid_stale_records_win_as_a_triple_and_a_directory_is_a_cache_miss() {
    let tree = Tree::new();
    let joined = join(&tree.root(), BLOB, HEIGHT, ROOT, CHAIN, Page::Account).unwrap();
    let evm = &joined.state.evm;
    // An existing completed shard can hold an older version. The current
    // in-memory records are nevertheless saved by 0x38c3192.
    let older = tree.live().join("checkpoint/42");
    fs::create_dir_all(&older).unwrap();
    drop(NativeShardKvStore::open(&older, EvmState).unwrap());
    fs::write(EvmState.checkpoint_complete_marker_path(&older), b"").unwrap();
    let stale = evm.save_and_reopen(42, &tree.0.join("stale")).unwrap();
    assert!(stale.scan_prefix(b"Ea").unwrap().is_empty());
    assert_eq!(stale.hashes(), evm.hashes());
    assert_eq!(stale.hashes().accounts_hash.n_elements, 1);
    drop(stale);

    // A move to a directory puts the staged file inside it. The path itself
    // remains non-regular, so the reader rebuilds from the empty live DB.
    let bad = older.join("lt_hashes.json");
    fs::remove_file(&bad).unwrap();
    fs::create_dir(&bad).unwrap();
    let rebuilt = evm.save_and_reopen(42, &tree.0.join("rebuilt")).unwrap();
    assert!(bad.is_dir());
    assert_eq!(fs::read_dir(&bad).unwrap().count(), 2);
    assert!(rebuilt.scan_prefix(b"Ea").unwrap().is_empty());
    assert_eq!(rebuilt.hashes(), &Default::default());
}

#[test]
fn unmarked_save_cannot_reopen_a_neighbor_or_the_save_return_string() {
    let tree = Tree::new();
    let joined = join(&tree.root(), BLOB, HEIGHT, ROOT, CHAIN, Page::Account).unwrap();
    let evm = &joined.state.evm;
    let target = tree.live().join("checkpoint/43");
    let marker = EvmState.checkpoint_complete_marker_path(&target);
    fs::create_dir_all(&marker).unwrap();
    let dest = tree.0.join("miss");
    let miss = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = evm.save_and_reopen(43, &dest);
    }));
    let text = miss.err().expect("missing exact-height scan must unwind");
    let reason = text
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| text.downcast_ref::<String>().map(String::as_str));
    assert_eq!(reason, Some("called `Option::unwrap()` on a `None` value"));
    assert!(marker.is_dir() && target.join("EvmState/CURRENT").is_file());
    assert_eq!(&read_lt_hashes_sidecar(&target).unwrap(), evm.hashes());
    assert!(!dest.join("EvmState").exists());
    assert!(!dest.join(COPY_HEIGHT_FILE).exists());
}
