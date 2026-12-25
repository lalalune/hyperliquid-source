//! #115 mode-2 checkpoint receipt on a private tree. No sockets or node process.
#![cfg(unix)]

use bincode_fork::ByteVec;
use hl_node::{cli::CheckpointHandoff, gossip::NativeEvmCheckpointStore};
use net_utils::{AbciStreamGreeting, EvmKvsMsg, GreetingHash};
use node_runtime::{
    Chain, EvmCheckpointHome, EvmCheckpointStore, GossipConfigInner, GossipStateRestore, NodeError,
    RestoredGossipState, StateQuorum, gossip_config::RootNodeIp,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use node115_db::{
    db_home::{COPY_HEIGHT_FILE, CheckpointMode, DbHome, Staging, publish},
    rocks_db::{RocksDbShard, ShardKvStore},
};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use std::{
    fs,
    io::{self, Read},
    net::Ipv4Addr,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HEIGHT: u64 = 37;
const MARKER: &str = "CHECKPOINT_COMPLETE_EVMSTATE";

struct Tree(PathBuf);

impl Tree {
    fn new(label: &str) -> Self {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("receipt-{label}-{}-{n}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn home(&self) -> EvmCheckpointHome {
        EvmCheckpointHome(self.0.join("evm").to_str().unwrap().to_owned())
    }
    fn db_home(&self) -> DbHome {
        DbHome::new(&self.0.join("evm")).unwrap()
    }
    fn height(&self, height: u64) -> PathBuf {
        self.db_home().checkpoint_dir_for_height(height)
    }
    fn staging(&self) -> Staging {
        Staging::new(self.0.to_str().unwrap())
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// The independently generated mode-2 vectors in RE-012 catchup-restore/fixture.py.
// Only the fixture decoder, state builder and trust decision are supplied here.
const ROOT: [u8; 32] = [
    117, 172, 94, 62, 201, 171, 247, 234, 222, 16, 109, 82, 155, 228, 124, 19, 193, 23, 175, 237,
    197, 156, 154, 237, 239, 17, 224, 129, 7, 193, 82, 111,
];
const LINKED: [u8; 32] = [
    71, 252, 243, 205, 108, 75, 63, 174, 114, 148, 88, 196, 133, 38, 143, 71, 29, 227, 35, 168, 36,
    162, 137, 4, 14, 13, 161, 54, 158, 65, 99, 184,
];

#[derive(Default)]
struct Restore {
    corrupt: bool,
    saw_marker: bool,
    builds: usize,
    captures: usize,
}

impl GossipStateRestore for Restore {
    type State = u8;
    type Decoded = u8;
    fn decode(bytes: &[u8]) -> Option<(u64, u8)> {
        match bytes {
            [0x92, height, value] => Some((u64::from(*height), *value)),
            _ => None,
        }
    }
    fn build(&mut self, value: u8, home: &EvmCheckpointHome, height: u64) -> (Chain, u8) {
        self.builds += 1;
        let directory = PathBuf::from(home.directory(height));
        assert!(directory.join("EvmState/CURRENT").is_file());
        self.saw_marker = directory.join(MARKER).is_file();
        (Chain::Testnet, value)
    }
    fn capture(&mut self, state: &u8) -> ReductionNode {
        self.captures += 1;
        ReductionNode::Nested(vec![ReductionRow {
            index: 58,
            value: ReductionNode::Leaf([*state ^ u8::from(self.corrupt); 32]),
        }])
    }
}

// Produce a fresh wire page only when the receiver asks for it. The
// process interruption tests use that boundary to wait for a batch commit.
struct Pages<F> {
    current: io::Cursor<Vec<u8>>,
    next: F,
}

impl<F: FnMut() -> Result<EvmKvsMsg, String>> Read for Pages<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !buf.is_empty() && self.current.position() == self.current.get_ref().len() as u64 {
            let page = (self.next)().map_err(io::Error::other)?;
            let mut bytes = Vec::new();
            net_utils::write_bincode_frame(&mut bytes, page, 3998).unwrap();
            self.current = io::Cursor::new(bytes);
        }
        self.current.read(buf)
    }
}

fn receive(
    tree: &Tree,
    accept: bool,
    restore: &mut Restore,
    read: impl FnMut() -> Result<EvmKvsMsg, String>,
) -> Result<RestoredGossipState<u8>, NodeError> {
    let stream = Pages {
        current: io::Cursor::new(Vec::new()),
        next: read,
    };
    receive_frames(tree, accept, restore, stream)
}

fn receive_frames(
    tree: &Tree,
    accept: bool,
    restore: &mut Restore,
    stream: impl Read,
) -> Result<RestoredGossipState<u8>, NodeError> {
    let mut greeting = Vec::new();
    net_utils::write_bincode_frame(&mut greeting, state_reply(), 4001).unwrap();
    let mut peer = Peer::new(greeting.as_slice().chain(stream));
    receive_stream(tree, accept, restore, &mut peer, LINKED)
}

fn state_reply() -> AbciStreamGreeting {
    AbciStreamGreeting::Kind0 {
        blob: ByteVec(vec![0x92, 37, 12]),
        height: HEIGHT,
        hash: Box::new(GreetingHash::Maps {
            first: LINKED,
            left: vec![],
            right: vec![],
            last: ROOT,
        }),
    }
}

// The selector sends [true, Default, Live], including when the configured
// live stream splits blocks. Never make a real connection in this test.
const REQUEST: [u8; 8] = [0, 0, 0, 3, 0, 1, 0, 0];
struct Peer<R> {
    input: R,
    request: Vec<u8>,
    fail_write: bool,
}

impl<R> Peer<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            request: Vec::new(),
            fail_write: false,
        }
    }
}

impl<R: Read> Read for Peer<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert_eq!(
            self.request, REQUEST,
            "read before sending the state greeting"
        );
        self.input.read(buf)
    }
}

impl<R> io::Write for Peer<R> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.fail_write && !self.request.is_empty() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = data.len().min(2);
        self.request.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn receive_stream(
    tree: &Tree,
    accept: bool,
    restore: &mut Restore,
    peer: &mut Peer<impl Read>,
    expected_link: [u8; 32],
) -> Result<RestoredGossipState<u8>, NodeError> {
    let handoff = CheckpointHandoff::Missing(GossipConfigInner {
        root_node_ips: vec![RootNodeIp::Ip(Ipv4Addr::new(192, 0, 2, 9))],
        try_new_peers: false,
        chain: Chain::Testnet,
        reserved_peer_ips: Default::default(),
        n_gossip_peers: None,
        split_client_blocks: true,
    });
    handoff
        .catch_up_peers()
        .unwrap()
        .restore_state_native(
            || 0,
            |addr, timeout| {
                assert_eq!(addr.to_string(), "192.0.2.9:4001");
                assert_eq!(timeout, Duration::from_secs(60));
                Ok(peer)
            },
            |vote, gate| {
                assert_eq!((vote.height, vote.l1_hash), (HEIGHT, expected_link));
                assert!(matches!(gate, StateQuorum::Maps { .. }));
                accept
            },
            &tree.home(),
            tree.staging(),
            restore,
        )
        .unwrap()
}

fn row(key: &[u8], value: &[u8]) -> (ByteVec, ByteVec) {
    (ByteVec(key.to_vec()), ByteVec(value.to_vec()))
}

fn populate(tree: &Tree) {
    use EvmKvsMsg::{Batch, Done};
    let dir = tree.height(HEIGHT);
    let mut pages = [
        Batch(vec![
            row(b"", b""),
            row(b"\0\xff", b"old"),
            row(b"\0\xff", b"mid"),
        ]),
        Batch(vec![
            row(b"\0\xff", b"\xff"),
            row(b"x", b"1"),
            row(b"x", b"2"),
        ]),
        Done,
    ]
    .into_iter();
    let mut restore = Restore::default();
    let result = receive(tree, true, &mut restore, || {
        assert!(!dir.join(MARKER).exists());
        assert!(!dir.join("CHECKPOINT_COMPLETE").exists());
        assert!(!dir.join("stale").exists());
        Ok(pages.next().expect("read beyond Done"))
    })
    .unwrap();
    assert_eq!(
        (result.state, result.height, result.evm_bytes),
        (12, HEIGHT, 209)
    );
    assert!(restore.saw_marker);
    assert!(fs::read(dir.join(MARKER)).unwrap().is_empty());
    assert_eq!(tree.db_home().find_checkpoint_at(HEIGHT).unwrap().path, dir);
}

fn assert_rows(home: &Path) {
    assert!(home.join("EvmState/CURRENT").is_file());
    let db = NativeShardKvStore::open(home, RocksDbShard::EvmState).unwrap();
    assert_eq!(
        db.keys("default").unwrap(),
        [vec![], vec![0, 255], vec![120]]
    );
    assert_eq!(db.get("default", b"").unwrap(), Some(vec![]));
    assert_eq!(db.get("default", b"\0\xff").unwrap(), Some(vec![255]));
    assert_eq!(db.get("default", b"x").unwrap(), Some(vec![50]));
}

#[test]
fn native_receipt_replaces_compacts_stages_restores_and_prunes() {
    let tree = Tree::new("restore");
    let dir = tree.height(HEIGHT);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("stale"), b"stale").unwrap();
    fs::write(dir.join("CHECKPOINT_COMPLETE"), b"prior").unwrap();
    let old = tree.height(HEIGHT - 1);
    fs::create_dir_all(&old).unwrap();
    fs::write(old.join(MARKER), []).unwrap();
    populate(&tree);
    assert!(old.join(MARKER).exists());
    assert!(tree.0.join("tmp").join(publish::STAGING_DIR).is_dir());
    assert!(tree.0.join("tmp/shell_rs_out").is_dir());

    let files: Vec<_> = fs::read_dir(dir.join("EvmState"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(
        files
            .iter()
            .any(|p| p.extension().is_some_and(|ext| ext == "sst"))
    );
    let opts = files
        .iter()
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("OPTIONS-")
        })
        .max()
        .unwrap();
    let options = fs::read_to_string(opts).unwrap();
    // The linked C++ layout probe separates the three L0 fields even
    // though PrepareForBulkLoad writes the same integer to each one.
    for setting in [
        "create_if_missing=true",
        "max_background_compactions=2",
        "max_background_flushes=4",
        "max_write_buffer_number=6",
        "min_write_buffer_number_to_merge=1",
        "num_levels=2",
        "level0_file_num_compaction_trigger=1073741824",
        "level0_slowdown_writes_trigger=1073741824",
        "level0_stop_writes_trigger=1073741824",
        "target_file_size_base=268435456",
        "max_compaction_bytes=1152921504606846976",
        "soft_pending_compaction_bytes_limit=0",
        "hard_pending_compaction_bytes_limit=0",
        "disable_auto_compactions=true",
    ] {
        assert_eq!(
            options
                .lines()
                .filter(|line| line.trim() == setting)
                .count(),
            1,
            "{setting}"
        );
    }
    let families = options
        .lines()
        .filter(|l| l.starts_with("[CFOptions "))
        .collect::<Vec<_>>();
    assert_eq!(families, [r#"[CFOptions "default"]"#]);

    let selected = tree.db_home().find_checkpoint_at(HEIGHT).unwrap();
    let live = DbHome::new(&tree.0.join("restored")).unwrap();
    let writes = live
        .restore_evm_checkpoint(&selected, CheckpointMode::Zero, publish::execute)
        .unwrap();
    assert!(writes.marker.is_none());
    writes.height.unwrap();
    assert_eq!(fs::read(live.root().join(COPY_HEIGHT_FILE)).unwrap(), b"37");
    tree.db_home()
        .prune_checkpoints_with(1, |p| fs::remove_dir_all(p), |_| panic!("prune failed"))
        .unwrap();
    assert!(!old.exists());
    assert!(dir.join(MARKER).exists());
    tree.db_home()
        .prune_checkpoints_with(0, |p| fs::remove_dir_all(p), |_| panic!("prune failed"))
        .unwrap();
    assert!(!dir.exists());
    assert_rows(live.root());
    assert_rows(live.root());
}

// Encode the boundary cases directly, independently of the sender.
fn frame(stream: &mut Vec<u8>, flag: u8, body: &[u8]) {
    stream.extend_from_slice(&(body.len() as u32).to_be_bytes());
    stream.push(flag);
    stream.extend_from_slice(body);
}

#[test]
fn failed_greeting_never_opens_the_height_or_consumes_a_page() {
    let tree = Tree::new("greeting");
    let dir = tree.height(HEIGHT);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(MARKER), b"prior").unwrap();
    let mut huge = 4_000_000_001u32.to_be_bytes().to_vec();
    huge.push(0);
    let mut lz4 = Vec::new();
    frame(&mut lz4, 1, &4_000_000_001u32.to_le_bytes());
    let mut malformed = Vec::new();
    frame(&mut malformed, 0, &[6]); // outside the six greeting tags
    for mut wire in [Vec::new(), huge, lz4, malformed] {
        let fail_write = wire.is_empty();
        let next = [0, 0, 0, 1, 0, 1];
        wire.extend(next);
        let mut peer = Peer::new(wire.as_slice());
        peer.fail_write = fail_write;
        let mut restore = Restore::default();
        let result = receive_stream(&tree, true, &mut restore, &mut peer, LINKED);
        assert!(matches!(result, Err(NodeError::Gossip(_))));
        let sent = if fail_write { 2 } else { REQUEST.len() };
        assert_eq!(peer.request, REQUEST[..sent]);
        assert_eq!(peer.input, next);
        assert_eq!(fs::read(dir.join(MARKER)).unwrap(), b"prior");
        assert!(!restore.saw_marker && !dir.join("EvmState").exists());
    }
}

#[test]
fn state_greeting_uses_its_own_budget_before_switching_to_page_limit() {
    let tree = Tree::new("greeting-budget");
    let mut wire = Vec::new();
    let mut reply = bincode_fork::encode_to_vec(state_reply(), bincode_fork::standard()).unwrap();
    // Valid state prefix, then padding beyond both the live greeting cap
    // and a checkpoint page. Only the first frame may use this much.
    reply.resize(4_000_001, 0);
    frame(&mut wire, 0, &reply);
    wire.extend(4_000_001u32.to_be_bytes());
    wire.push(0);
    wire.push(23);
    let mut peer = Peer::new(wire.as_slice());
    let mut restore = Restore::default();
    let result = receive_stream(&tree, true, &mut restore, &mut peer, LINKED);
    assert!(matches!(result, Err(NodeError::EvmKvsRead(_))));
    assert_eq!(peer.request, REQUEST);
    assert_eq!(peer.input, [23]);
    assert!(!restore.saw_marker && !tree.height(HEIGHT).exists());
}

#[test]
fn framed_receipt_checks_wire_and_lz4_limits_and_stops_at_done() {
    for compressed in [false, true] {
        for n in [4_000_000u32, 4_000_001] {
            let tree = Tree::new("wire");
            let mut bytes = vec![];
            // One ordered batch reaches the database before the second frame.
            frame(&mut bytes, 0, &[0, 2, 1, b'x', 1, 1, 1, b'x', 1, 2]);
            if compressed {
                let mut literal = n.to_le_bytes().to_vec();
                literal.extend([0x10, 1]); // LZ4 literal Done
                frame(&mut bytes, 1, &literal);
            } else {
                bytes.extend(n.to_be_bytes());
                bytes.push(0);
                if n == 4_000_000 {
                    // The decoder consumes a prefix and accepts trailing bytes.
                    bytes.push(1);
                    bytes.resize(bytes.len() + n as usize - 1, 0);
                }
            }
            let next = [0, 0, 0, 1, 0, 42];
            bytes.extend(next);
            let mut stream = bytes.as_slice();
            let mut restore = Restore::default();
            let result = receive_frames(&tree, true, &mut restore, &mut stream);
            // An oversized plain frame fails on the header alone. A compressed
            // frame is consumed before the decoded length is checked.
            assert_eq!(stream, next);
            let dir = tree.height(HEIGHT);
            if n == 4_000_000 {
                assert_eq!(result.unwrap().evm_bytes, 68);
                assert!(restore.saw_marker);
                let db = NativeShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
                assert_eq!(db.get("default", b"x").unwrap(), Some(vec![2]));
            } else {
                assert!(matches!(result, Err(NodeError::EvmKvsRead(_))));
                assert!(!restore.saw_marker && !dir.exists());
            }
        }
    }
}

#[test]
fn decoder_budget_and_counted_database_bytes_are_independent() {
    // One tag, row count and two lengths cost 4+8+8+8 after refunding
    // the descriptor. The database charges the two 16-byte slices.
    for n in [3_999_972u32, 3_999_973] {
        let tree = Tree::new("decode");
        let mut payload = vec![0, 1, 0, 252];
        payload.extend(n.to_le_bytes());
        payload.resize(payload.len() + n as usize, 0x57);
        let mut bytes = Vec::new();
        frame(&mut bytes, 0, &payload);
        frame(&mut bytes, 0, &[1]);
        let mut stream = bytes.as_slice();
        let mut restore = Restore::default();
        let result = receive_frames(&tree, true, &mut restore, &mut stream);
        let dir = tree.height(HEIGHT);
        if n == 3_999_972 {
            assert_eq!(result.unwrap().evm_bytes, 4_000_004);
            assert!(stream.is_empty() && restore.saw_marker);
            let db = NativeShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
            assert_eq!(db.get("default", b"").unwrap().unwrap(), &payload[8..]);
        } else {
            assert!(matches!(result, Err(NodeError::EvmKvsRead(s)) if s.contains("LimitExceeded")));
            assert_eq!(stream, [0, 0, 0, 1, 0, 1]);
            assert!(!restore.saw_marker && !dir.exists());
        }
    }
}

#[test]
fn admission_and_failures_bound_exactly_which_height_is_removed() {
    let tree = Tree::new("reject");
    let dir = tree.height(HEIGHT);
    let sibling = tree.height(HEIGHT + 1);
    for path in [&dir, &sibling] {
        fs::create_dir_all(path).unwrap();
        fs::write(path.join(MARKER), b"prior").unwrap();
    }
    let mut restore = Restore::default();
    assert!(matches!(
        receive(&tree, false, &mut restore, || panic!("not admitted")),
        Err(NodeError::L1HashNoQuorum)
    ));
    assert_eq!(fs::read(dir.join(MARKER)).unwrap(), b"prior");
    for failure in [Ok(EvmKvsMsg::Batch(vec![])), Err("truncated page".into())] {
        let mut pages = [Ok(EvmKvsMsg::Batch(vec![row(b"k", b"v")])), failure].into_iter();
        let error = receive(&tree, true, &mut restore, || pages.next().unwrap()).unwrap_err();
        assert!(matches!(error, NodeError::EvmKvsRead(_)));
        assert!(!dir.exists());
        assert_eq!(fs::read(sibling.join(MARKER)).unwrap(), b"prior");
    }
    restore.corrupt = true;
    let error = receive(&tree, true, &mut restore, || Ok(EvmKvsMsg::Done)).unwrap_err();
    assert!(matches!(error, NodeError::AbciDigestMismatch { .. }));
    assert!(restore.saw_marker);
    assert!(!dir.exists());
    assert_eq!(fs::read(sibling.join(MARKER)).unwrap(), b"prior");
}

#[test]
fn paths_are_bound_to_the_admitted_height_and_bad_manifests_prevent_open() {
    let tree = Tree::new("path");
    let home = tree.home();
    assert!(
        NativeEvmCheckpointStore::for_height(&EvmCheckpointHome(String::new()), 0, tree.staging())
            .is_err()
    );
    assert!(NativeEvmCheckpointStore::for_height(&home, 0, Staging::new("")).is_err());
    let mut store = NativeEvmCheckpointStore::for_height(&home, u64::MAX, tree.staging()).unwrap();
    let other = home.directory(0);
    fs::create_dir_all(&other).unwrap();
    fs::write(Path::new(&other).join(MARKER), b"prior").unwrap();
    assert!(!store.is_dir(&other));
    assert!(!store.is_file(&format!("{other}/{MARKER}")));
    assert!(store.remove_dir(&other).is_err());
    assert!(store.open_evm(&format!("{other}/EvmState")).is_err());
    assert!(
        store
            .write_empty_marker(&format!("{other}/{MARKER}"))
            .is_err()
    );
    assert_eq!(fs::read(Path::new(&other).join(MARKER)).unwrap(), b"prior");
    let db = tree.height(u64::MAX).join("EvmState");
    fs::create_dir_all(&db).unwrap();
    fs::write(db.join("CURRENT"), b"MANIFEST-999999\n").unwrap();
    assert!(store.open_evm(db.to_str().unwrap()).is_err());
    assert!(tree.db_home().find_checkpoint_at(u64::MAX).is_none());
}

#[test]
fn an_existing_marker_is_untouched_and_a_blocked_open_reads_no_frames() {
    let tree = Tree::new("marker");
    let dir = tree.height(HEIGHT);
    let marker = dir.join(MARKER);
    let mut restore = Restore::default();
    let mut reads = 0;
    receive(&tree, true, &mut restore, || {
        reads += 1;
        // A regular file already exists when the Done path probes it.
        fs::write(&marker, b"present").unwrap();
        Ok(EvmKvsMsg::Done)
    })
    .unwrap();
    assert_eq!(reads, 1);
    assert!(restore.saw_marker);
    assert_eq!((restore.builds, restore.captures), (1, 1));
    assert_eq!(fs::read(&marker).unwrap(), b"present");
    assert!(!tree.0.join("tmp").exists());

    fs::remove_dir_all(&dir).unwrap();
    fs::write(&dir, b"unrelated regular file").unwrap();
    let error = receive(&tree, true, &mut restore, || panic!("open failed")).unwrap_err();
    assert!(matches!(error, NodeError::EvmKvsRead(_)));
    assert_eq!(fs::read(&dir).unwrap(), b"unrelated regular file");
    assert!(tree.db_home().find_checkpoint_at(HEIGHT).is_none());
}

// Spawn only this test binary. A separate process holds the real database
// lock and WAL, so killing it cannot run any RocksDB destructor.
const CHILD: &str = "HL115_NATIVE_RECEIPT_CHILD";

fn child(tree: &Tree, mode: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "receipt_child", "--nocapture"])
        .current_dir(&tree.0)
        .env(CHILD, mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    cmd
}

#[test]
fn receipt_child() {
    let Ok(mode) = std::env::var(CHILD) else {
        return;
    };
    let root = std::env::current_dir().unwrap();
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("receipt-")
    );
    // The parent owns and removes this tree.
    let tree = std::mem::ManuallyDrop::new(Tree(root));
    let mut restore = Restore::default();
    if mode == "move-fails" || mode == "generic-marker" {
        // A completed sibling must never stand in for the requested height.
        let sibling = tree.height(HEIGHT + 1);
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join(MARKER), []).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            receive(&tree, true, &mut restore, || {
                if mode == "generic-marker" {
                    fs::write(tree.height(HEIGHT).join("CHECKPOINT_COMPLETE"), []).unwrap();
                }
                Ok(EvmKvsMsg::Done)
            })
        }));
        if mode == "move-fails" {
            let panic = result.expect_err("unmarked height reached the builder");
            assert_eq!(
                panic.downcast_ref::<&str>().copied(),
                Some("called `Option::unwrap()` on a `None` value")
            );
            assert_eq!((restore.builds, restore.captures), (0, 0));
        } else {
            let joined = result.unwrap().unwrap();
            assert_eq!((joined.height, joined.evm_bytes), (HEIGHT, 0));
            assert_eq!((restore.builds, restore.captures), (1, 1));
        }
        assert!(!restore.saw_marker);
        assert!(sibling.join(MARKER).is_file());
        fs::write(tree.0.join("checked"), []).unwrap();
        return;
    }
    if mode == "early-state-error" {
        // Both greetings have valid links. Their state fails after Done,
        // before an absent marker could trigger the selector's unwrap.
        for blob in [vec![0xc1], vec![0x92, 38, 12]] {
            let linked = node115_abci::abci_hash::compute_linked_l1_digest(&blob, &ROOT);
            let greeting = AbciStreamGreeting::Kind0 {
                blob: ByteVec(blob.clone()),
                height: HEIGHT,
                hash: Box::new(GreetingHash::Maps {
                    first: linked,
                    left: vec![],
                    right: vec![],
                    last: ROOT,
                }),
            };
            let mut bytes = Vec::new();
            net_utils::write_bincode_frame(&mut bytes, greeting, 4001).unwrap();
            net_utils::write_bincode_frame(&mut bytes, EvmKvsMsg::Done, 4001).unwrap();
            let mut peer = Peer::new(bytes.as_slice());
            let error = receive_stream(&tree, true, &mut restore, &mut peer, linked).unwrap_err();
            if blob[0] == 0xc1 {
                assert!(matches!(error, NodeError::AbciStateDeserialize(_)));
            } else {
                assert!(matches!(
                    error,
                    NodeError::L1HashHeightMismatch {
                        expected: HEIGHT,
                        found: 38
                    }
                ));
            }
            assert!(peer.input.is_empty());
            assert_eq!((restore.builds, restore.captures), (0, 0));
            assert!(!tree.height(HEIGHT).exists());
        }
        fs::write(tree.0.join("checked"), []).unwrap();
        return;
    }
    assert!(matches!(mode.as_str(), "interrupt" | "write-limit"));
    let mut page = 0;
    let result = receive(&tree, true, &mut restore, || {
        page += 1;
        match page {
            1 => Ok(EvmKvsMsg::Batch(vec![row(b"key", b"prior")])),
            2 if mode == "write-limit" => {
                // RocksDB may reserve space when it creates the WAL. Wait
                // until the first small write succeeds before imposing the
                // limit on this child alone.
                let limited = Command::new("prlimit")
                    .arg("--pid")
                    .arg(std::process::id().to_string())
                    .arg("--fsize=65536:65536")
                    .status()
                    .unwrap();
                assert!(limited.success());
                fs::write(tree.0.join("first-batch"), []).unwrap();
                Ok(EvmKvsMsg::Batch(vec![
                    row(b"key", b"new"),
                    row(b"other", &vec![0x7b; 400_000]),
                ]))
            }
            2 => Ok(EvmKvsMsg::Batch(vec![
                row(b"key", b"new"),
                row(b"other", &[0x7b; 100_000]),
            ])),
            _ if mode == "write-limit" => panic!("write limit did not stop the batch"),
            _ => {
                // The request for another frame proves both DB::write calls
                // returned. No Done, compaction, close or marker has occurred.
                fs::write(tree.0.join("ready"), []).unwrap();
                let _ = io::stdin().read_exact(&mut [0u8]);
                panic!("writer was allowed to exit normally")
            }
        }
    });
    assert_eq!(mode, "write-limit");
    assert_eq!(page, 2);
    assert!(matches!(result, Err(NodeError::EvmKvsRead(_))));
    assert!(!tree.height(HEIGHT).exists());
    fs::write(tree.0.join("write-error"), []).unwrap();
}

// Only the test child lacks mv. Record a real failed marker move separately
// from the later join, which can still use a generic completion marker.
fn without_marker_move(mode: &str) -> Tree {
    let tree = Tree::new(mode);
    let empty = tree.0.join("no-commands");
    fs::create_dir(&empty).unwrap();
    let child = child(&tree, mode).env("PATH", &empty).output().unwrap();
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(child.status.success(), "{stderr}");
    assert!(tree.0.join("checked").is_file());
    if mode == "move-fails" {
        assert!(stderr.contains("cli/evm_checkpoint.rs:"), "{stderr}");
    }
    let staged = fs::read_dir(tree.0.join("tmp").join(publish::STAGING_DIR))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(
        staged.len(),
        if mode == "early-state-error" { 2 } else { 1 }
    );
    for file in staged {
        assert!(fs::read(file).unwrap().is_empty());
    }
    tree
}

#[test]
fn a_failed_marker_move_is_best_effort_and_keeps_the_staged_file() {
    let tree = without_marker_move("move-fails");
    assert!(tree.height(HEIGHT).join("EvmState/CURRENT").is_file());
    assert!(tree.db_home().find_checkpoint_at(HEIGHT).is_none());
}

#[test]
fn generic_marker_alone_admits_the_requested_height() {
    let tree = without_marker_move("generic-marker");
    let row = tree.db_home().find_checkpoint_at(HEIGHT).unwrap();
    assert_eq!(row.path, tree.height(HEIGHT));
    assert!(!row.path.join(MARKER).exists());
}

#[test]
fn decode_and_height_errors_precede_the_marker_requirement() {
    let tree = without_marker_move("early-state-error");
    assert!(!tree.height(HEIGHT).exists());
}

fn kill_before_done(tree: &Tree) {
    let mut writer = child(tree, "interrupt").spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !tree.0.join("ready").is_file() {
        if let Some(status) = writer.try_wait().unwrap() {
            panic!("writer exited before second batch: {status}");
        }
        if Instant::now() >= deadline {
            let _ = writer.kill();
            let _ = writer.wait();
            panic!("writer never reached third read");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    writer.kill().unwrap();
    assert_eq!(writer.wait().unwrap().signal(), Some(9));
    assert!(tree.db_home().find_checkpoint_at(HEIGHT).is_none());
    assert!(!tree.height(HEIGHT).join(MARKER).exists());
}

#[test]
fn killed_before_done_keeps_complete_pages_private_and_retry_replaces_them() {
    let tree = Tree::new("kill");
    kill_before_done(&tree);
    let dir = tree.height(HEIGHT);
    {
        let db = NativeShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
        assert_eq!(db.get("default", b"key").unwrap().unwrap(), b"new");
        assert_eq!(
            db.get("default", b"other").unwrap().unwrap(),
            vec![0x7b; 100_000]
        );
    }
    assert!(tree.db_home().find_checkpoint_at(HEIGHT).is_none());
    populate(&tree);
    assert_rows(&dir);
}

fn nonempty_wal(dir: &Path) -> PathBuf {
    let logs = fs::read_dir(dir.join("EvmState"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension().is_some_and(|ext| ext == "log") && p.metadata().unwrap().len() > 0
        })
        .collect::<Vec<_>>();
    assert_eq!(logs.len(), 1);
    logs.into_iter().next().unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn a_file_limit_interrupts_a_real_wal_write_and_exercises_submission_failure() {
    // The child sets its own 64 KiB file limit after the first write.
    // Exercise both Linux dispositions for a write beyond that limit.
    for ignore_signal in [false, true] {
        let tree = Tree::new("write");
        let output = Command::new("sh")
            .args([
                "-c",
                r#"if [ "$1" = ignore ]; then trap "" XFSZ; else trap - XFSZ; fi
                   ulimit -c 0 && exec "$2" --exact receipt_child --nocapture"#,
                "sh",
                if ignore_signal { "ignore" } else { "terminate" },
            ])
            .arg(std::env::current_exe().unwrap())
            .env(CHILD, "write-limit")
            .current_dir(&tree.0)
            // Pipe the child's diagnostics. An inherited regular log may
            // itself have an offset above the file limit.
            .output()
            .unwrap();
        let status = output.status;
        assert!(tree.0.join("first-batch").is_file(), "{output:?}");
        let dir = tree.height(HEIGHT);
        assert!(tree.db_home().find_checkpoint_at(HEIGHT).is_none());
        if ignore_signal {
            // EFBIG returned through DB::write and the receiver closed
            // the DB and removed this height before returning the error.
            assert!(
                status.success() && tree.0.join("write-error").is_file(),
                "{output:?}"
            );
            assert!(!dir.exists());
        } else {
            assert_eq!(status.signal(), Some(25)); // Linux x86-64 SIGXFSZ.
            let written = fs::metadata(nonempty_wal(&dir)).unwrap().len();
            assert_eq!(written, 65_536);
            let db = NativeShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
            assert_eq!(db.get("default", b"key").unwrap().unwrap(), b"prior");
            assert!(db.get("default", b"other").unwrap().is_none());
        }
        populate(&tree);
        assert_rows(&dir);
    }
}

#[test]
fn torn_last_wal_fragment_cannot_publish_a_partial_batch() {
    let tree = Tree::new("torn");
    kill_before_done(&tree);
    let dir = tree.height(HEIGHT);
    let wal = nonempty_wal(&dir);
    // Model a torn last WAL fragment separately from the real SIGKILL.
    // The second page spans multiple 32 KiB log blocks.
    let log = fs::OpenOptions::new().write(true).open(&wal).unwrap();
    let size = log.metadata().unwrap().len();
    assert!(size > 100_000);
    log.set_len(size - 1).unwrap();
    drop(log);
    let db = NativeShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
    assert_eq!(db.get("default", b"key").unwrap().unwrap(), b"prior");
    assert!(db.get("default", b"other").unwrap().is_none());
    drop(db);
    assert!(tree.db_home().find_checkpoint_at(HEIGHT).is_none());
    populate(&tree);
    assert_rows(&dir);
}
