//! Exercise the state-worker interleaving using channels, not sleeps.
use node_runtime::{
    Chain, EvmCheckpointHome, EvmCheckpointStore, GossipStateRestore, NodeError, StateQuorum,
    bincode_fork::ByteVec,
    net_utils::{
        AbciStreamGreeting, EvmKvsMsg, FramedTcpStream, GreetingHash, gossip::BroadcastGroup,
    },
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::{
    cell::RefCell,
    net::{Ipv4Addr, TcpListener, TcpStream},
    rc::Rc,
    sync::{
        Mutex,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(15);
struct Worker {
    started: SyncSender<()>,
    release: Receiver<()>,
    finished: SyncSender<()>,
}
static ONCE: Mutex<Option<Worker>> = Mutex::new(None);
type Log = Rc<RefCell<String>>;
struct Restore(Log, u8);
struct State(Log, u64);
impl Drop for State {
    fn drop(&mut self) {
        self.0.borrow_mut().push('X');
    }
}
fn leaf() -> [u8; 32] {
    std::array::from_fn(|i| (i * 7 + 9) as u8)
}
impl GossipStateRestore for Restore {
    type Decoded = u8;
    type State = State;
    fn decode(bytes: &[u8]) -> Option<(u64, u8)> {
        let w = ONCE.lock().unwrap().take().unwrap();
        w.started.send(()).unwrap();
        w.release.recv_timeout(LIMIT).unwrap();
        assert_eq!(bytes[0], 0x92);
        let mode = bytes[1];
        assert_eq!(bytes[2], 0xcf);
        let height = u64::from_be_bytes(bytes[3..].try_into().unwrap());
        w.finished.send(()).unwrap();
        match mode {
            1 => None,
            2 => panic!("synthetic decode panic"),
            3 => Some((height.wrapping_add(1), mode)),
            _ => Some((height, mode)),
        }
    }
    fn build(&mut self, v: u8, h: &EvmCheckpointHome, height: u64) -> (Chain, State) {
        self.0.borrow_mut().push('B');
        assert_eq!(h.0, "fixture");
        assert_eq!(v, self.1);
        (
            if v == 4 { Chain::Sandbox } else { Chain::Local },
            State(self.0.clone(), height),
        )
    }
    fn capture(&mut self, state: &State) -> ReductionNode {
        self.0.borrow_mut().push('C');
        if state.1 == 0 {
            ReductionNode::Leaf(leaf())
        } else {
            ReductionNode::Nested(vec![ReductionRow {
                index: 58,
                value: ReductionNode::Leaf(leaf()),
            }])
        }
    }
}

struct Storage {
    log: Log,
    mode: u8,
    flags: u8,
    dir: String,
    started: Receiver<()>,
    release: SyncSender<()>,
}
impl EvmCheckpointStore for Storage {
    type Database = ();
    fn is_dir(&mut self, path: &str) -> bool {
        assert_eq!(path, self.dir);
        let mut events = self.log.borrow_mut();
        if events.is_empty() {
            // Decode has started, remains blocked and has no borrowed state.
            self.started.recv_timeout(LIMIT).unwrap();
            events.push('D');
            false
        } else {
            events.push('D');
            self.flags != 1
        }
    }
    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        assert_eq!(path, self.dir);
        self.log.borrow_mut().push('R');
        if self.flags == 2 {
            Err("cleanup".into())
        } else {
            Ok(())
        }
    }
    fn open_evm(&mut self, path: &str) -> Result<(), String> {
        assert_eq!(path, format!("{}/EvmState", self.dir));
        self.log.borrow_mut().push('O');
        if self.mode == 38 {
            Err("open".into())
        } else {
            Ok(())
        }
    }
    fn submit(&mut self, _: &mut (), _: Vec<(ByteVec, ByteVec)>) -> Result<(), String> {
        panic!()
    }
    fn compact_all(&mut self, _: &mut ()) {
        self.log.borrow_mut().push('K');
    }
    fn is_file(&mut self, path: &str) -> bool {
        assert_eq!(path, format!("{}/CHECKPOINT_COMPLETE_EVMSTATE", self.dir));
        self.log.borrow_mut().push('F');
        false
    }
    fn write_empty_marker(&mut self, _: &str) -> Result<(), String> {
        self.log.borrow_mut().push('M');
        self.release.send(()).unwrap();
        if self.flags == 3 {
            Err("marker".into())
        } else {
            Ok(())
        }
    }
}

fn execute(
    peer: &mut FramedTcpStream,
    stream: &mut FramedTcpStream,
    mode: u8,
    flags: u8,
    height: u64,
) {
    let (start, started) = sync_channel(1);
    let (release, wait) = sync_channel(1);
    let (finish, finished) = sync_channel(1);
    *ONCE.lock().unwrap() = Some(Worker {
        started: start,
        release: wait,
        finished: finish,
    });
    let log = Rc::new(RefCell::new(String::new()));
    let mut storage = Storage {
        log: log.clone(),
        mode,
        flags,
        dir: format!("fixture/checkpoint/{height}"),
        started,
        release,
    };
    let mut restore = Restore(log.clone(), mode);
    // Independent MessagePack construction and standard BLAKE3.
    let mut preimage = vec![];
    if height != 0 {
        preimage.extend([0x91, 0x92, 58]);
    }
    preimage.extend([0xd9, 66]);
    preimage.extend(b"0x");
    preimage.extend(blake3::Hash::from_bytes(leaf()).to_hex().as_bytes());
    let actual = *blake3::hash(&preimage).as_bytes();
    let mut last = actual;
    if (5..=36).contains(&mode) {
        last[(mode - 5) as usize] ^= 1;
    }
    let mut blob = vec![0x92, mode, 0xcf];
    blob.extend(height.to_be_bytes());
    let first = *blake3::Hasher::new()
        .update(blake3::hash(&blob).as_bytes())
        .update(&last)
        .finalize()
        .as_bytes();
    let hash = Box::new(if height == 0 {
        GreetingHash::Signatures {
            first,
            left: vec![],
            right: vec![],
            last,
        }
    } else {
        GreetingHash::Maps {
            first,
            left: vec![],
            right: vec![],
            last,
        }
    });
    peer.send_bincode(AbciStreamGreeting::Kind0 {
        blob: ByteVec(blob.clone()),
        height,
        hash: hash.clone(),
    })
    .unwrap();
    if mode == 37 {
        peer.send_bincode(EvmKvsMsg::Batch(vec![])).unwrap();
    }
    peer.send_bincode(EvmKvsMsg::Done).unwrap();
    peer.send_bytes(&[99], None, None).unwrap();
    let mut gates = String::new();
    let output = EvmCheckpointHome("fixture".into()).restore_state(
        stream,
        BroadcastGroup::Default,
        Chain::Local,
        |h, d, q| {
            assert_eq!((h, d), (height, &first));
            gates.push(match q {
                StateQuorum::Left(_) => 'L',
                StateQuorum::Right(_) => 'R',
                StateQuorum::Maps { .. } => 'M',
            });
            true
        },
        &mut storage,
        &mut restore,
    );
    if mode >= 37 {
        // If the page failure path joined first, the worker would time out.
        storage.release.send(()).unwrap();
    }
    finished.recv_timeout(LIMIT).unwrap();
    assert_eq!(peer.recv_bytes(None, None).unwrap(), [1, 0, 0]);
    let next = stream.recv_bytes(None, None).unwrap();
    if next == [1] {
        assert_eq!(stream.recv_bytes(None, None).unwrap(), [99]);
    }
    let reason = match &output {
        Ok(s) => {
            assert_eq!((s.state.1, s.height, s.evm_bytes), (height, height, 0));
            assert_eq!(s.serialized_state.0, blob);
            assert_eq!(s.hash, hash);
            "accepted".to_owned()
        }
        Err(NodeError::EvmKvsRead(reason)) => reason.clone(),
        Err(e) => {
            if let NodeError::AbciDigestMismatch { computed, quorum } = e {
                assert_eq!((*computed, *quorum), (actual, last));
            }
            e.to_string()
        }
    };
    println!(
        "{mode} {flags} {height} {gates} {} {} {reason}",
        log.borrow(),
        next[0]
    );
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--reference") {
        let mut input = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut input).unwrap();
        println!("{}", blake3::hash(&input));
        return;
    }
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |x| {
        if x.payload().downcast_ref::<&str>() != Some(&"synthetic decode panic") {
            hook(x);
        }
    }));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let c = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (p, _) = listener.accept().unwrap();
    for s in [&c, &p] {
        s.set_read_timeout(Some(LIMIT)).unwrap();
    }
    let mut stream = FramedTcpStream::new(c, 4096, 4096).unwrap();
    let mut peer = FramedTcpStream::new(p, 4096, 4096).unwrap();
    for height in [0, u64::MAX] {
        for mode in 0..=38 {
            for flags in 0..4 {
                execute(&mut peer, &mut stream, mode, flags, height);
            }
        }
    }
    for i in 0..=255u8 {
        let computed = std::array::from_fn(|n| i.wrapping_add(n as u8));
        let quorum = std::array::from_fn(|n| i.wrapping_sub(n as u8));
        println!("{}", NodeError::L1HashMismatch { computed, quorum });
        println!("{}", NodeError::AbciDigestMismatch { computed, quorum });
    }
}
