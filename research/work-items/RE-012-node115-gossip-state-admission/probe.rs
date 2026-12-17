//! Handwritten uncompressed frames and an independent BLAKE3 oracle.
//! No keys, chain state, filesystem writes or non-loopback sockets.
use node_runtime::{
    EvmCheckpointHome, EvmCheckpointStore, NodeError, StateQuorum,
    bincode_fork::ByteVec,
    net_utils::{FramedTcpStream, WireSignature, gossip::BroadcastGroup},
};
use std::{
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::Duration,
};

#[derive(Default)]
struct Storage(String);
impl EvmCheckpointStore for Storage {
    type Database = ();
    fn is_dir(&mut self, _: &str) -> bool {
        self.0.push('D');
        false
    }
    fn remove_dir(&mut self, _: &str) -> Result<(), String> {
        panic!()
    }
    fn open_evm(&mut self, _: &str) -> Result<(), String> {
        self.0.push('O');
        Ok(())
    }
    fn submit(&mut self, _: &mut (), _: Vec<(ByteVec, ByteVec)>) -> Result<(), String> {
        panic!()
    }
    fn compact_all(&mut self, _: &mut ()) {
        self.0.push('C');
    }
    fn is_file(&mut self, _: &str) -> bool {
        self.0.push('F');
        false
    }
    fn write_empty_marker(&mut self, _: &str) -> Result<(), String> {
        self.0.push('M');
        Ok(())
    }
}

fn send(peer: &mut TcpStream, bytes: &[u8]) {
    peer.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
    peer.write_all(&[0]).unwrap();
    peer.write_all(bytes).unwrap();
}

fn signature(n: u8) -> WireSignature {
    WireSignature {
        limbs: [n as u64; 8],
        recovery: n & 1,
    }
}

#[derive(Default)]
struct Case {
    kind: u8,
    hash: u8,
    len: usize,
    height: u64,
    gates: u8,
    flip: usize,
    malformed: u8,
}

fn run(peer: &mut TcpStream, stream: &mut FramedTcpStream, c: Case) {
    let Case {
        kind,
        hash,
        len,
        height,
        gates,
        flip,
        malformed,
    } = c;
    let mut blob: Vec<u8> = (0..len).map(|i| (i * 73 + 5) as u8).collect();
    let mut last: [u8; 32] = std::array::from_fn(|i| (3 + 7 * i) as u8);
    let mut first = *blake3::Hasher::new()
        .update(blake3::hash(&blob).as_bytes())
        .update(&last)
        .finalize()
        .as_bytes();
    match flip {
        1..=32 => first[flip - 1] ^= 0x80,
        33..=64 => last[flip - 33] ^= 1,
        65.. => blob[flip - 65] ^= 1,
        _ => (),
    }
    let mut msg = vec![kind];
    if kind == 1 {
        msg.extend([10, 20, 30]);
    }
    if kind == 0 {
        if len > 250 {
            msg.push(251);
            msg.extend((len as u16).to_le_bytes());
        } else {
            msg.push(len as u8);
        }
        msg.extend(&blob);
        if height > 250 {
            msg.push(253);
            msg.extend(height.to_le_bytes());
        } else {
            msg.push(height as u8);
        }
        msg.push(hash);
        if hash == 2 {
            msg.extend([0; 3 * 2050]);
        } else {
            msg.extend(first);
            for n in [11, 22] {
                msg.push(1);
                if hash == 1 {
                    msg.extend([n + 1; 20]);
                }
                msg.extend([n; 8]);
                msg.push(n & 1);
            }
            msg.extend(last);
        }
    }
    match malformed {
        1 => {
            msg.pop();
            send(peer, &msg);
        }
        2 => {
            peer.write_all(&4_000_000_001u32.to_be_bytes()).unwrap();
            peer.write_all(&[0]).unwrap();
        }
        3 => {
            msg.extend([7, 8]);
            send(peer, &msg);
        }
        _ => send(peer, &msg),
    }
    send(peer, &[1]);
    send(peer, &[99]);
    let mut storage = Storage::default();
    let mut log = String::new();
    let group = (kind + hash + gates) & 1;
    let result = EvmCheckpointHome("test".into()).request_state(
        stream,
        if group == 0 {
            BroadcastGroup::Default
        } else {
            BroadcastGroup::SplitClientBlocks
        },
        |h, digest, q| {
            assert_eq!(h, height);
            assert_eq!(digest, &first);
            match q {
                StateQuorum::Left(a) => {
                    assert_eq!(a, [signature(11)]);
                    log.push('L');
                    gates & 1 != 0
                }
                StateQuorum::Right(b) => {
                    assert_eq!(b, [signature(22)]);
                    log.push('R');
                    gates & 2 != 0
                }
                StateQuorum::Maps { left, right } => {
                    assert_eq!(left, [([12; 20], signature(11))]);
                    assert_eq!(right, [([23; 20], signature(22))]);
                    log.push('M');
                    gates & 1 != 0
                }
            }
        },
        &mut storage,
    );
    let mut requests = FramedTcpStream::new(peer.try_clone().unwrap(), 32, 32).unwrap();
    assert_eq!(requests.recv_bytes(None, None).unwrap(), [1, group, 0]);
    let outcome = match result {
        Ok(state) => {
            assert_eq!(
                (
                    state.height,
                    state.l1_hash,
                    state.abci_digest,
                    state.serialized_state.0,
                    state.evm_bytes
                ),
                (height, first, last, blob, 0)
            );
            "accepted"
        }
        Err(NodeError::Gossip(reason)) => {
            if malformed == 2 {
                assert!(reason.contains("4000000001 exceeds limit 4000000000"));
            }
            "decode"
        }
        Err(NodeError::L1HashMismatch) => "L1HashMismatch",
        Err(NodeError::L1HashNoQuorum) => "L1HashNoQuorum",
        Err(NodeError::PeerInconsistentGreeting) => "PeerInconsistentGreeting",
        Err(NodeError::PeerNoQuorumL1Hash) => "PeerNoQuorumL1Hash",
        Err(NodeError::PeerRateLimit) => "PeerRateLimit",
        Err(NodeError::PeerFull) => "PeerFull",
        err => panic!("{err:?}"),
    };
    let next = stream.recv_bytes(None, None).unwrap();
    if next == [1] {
        assert_eq!(stream.recv_bytes(None, None).unwrap(), [99]);
    }
    assert_eq!(next.len(), 1);
    println!(
        "{kind} {hash} {len} {height} {gates} {flip} {malformed} {group} {log}:{} {outcome} {}",
        storage.0, next[0]
    );
}

fn main() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    for s in [&socket, &peer] {
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    let mut stream = FramedTcpStream::new(socket, u64::MAX, u64::MAX).unwrap();
    let mut replay = |c| run(&mut peer, &mut stream, c);
    for kind in 1..=6 {
        replay(Case {
            kind,
            ..Case::default()
        });
    }
    for hash in 2..=3 {
        replay(Case {
            hash,
            ..Case::default()
        });
    }
    for hash in 0..=1 {
        for flip in 0..=96 {
            for gates in 0..=3 {
                replay(Case {
                    hash,
                    len: 32,
                    height: 37,
                    gates,
                    flip,
                    ..Case::default()
                });
            }
        }
        for len in [
            0, 1, 63, 64, 65, 250, 251, 1000, 1001, 1023, 1024, 1025, 2048, 4097, 8192,
        ] {
            for height in [0, 1, u64::MAX] {
                replay(Case {
                    hash,
                    len,
                    height,
                    gates: 3,
                    ..Case::default()
                });
            }
        }
        for malformed in 1..=3 {
            replay(Case {
                hash,
                gates: 3,
                malformed,
                ..Case::default()
            });
        }
    }
}
