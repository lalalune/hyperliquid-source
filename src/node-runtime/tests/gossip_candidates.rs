//! RE-012 #115 0x5a84ac8..0x5a86a77, 0x5646050 and 0x5a8a350.
use net_utils::{
    GossipRpcRequest, GossipRpcResponse, PeerEntry, TcpListener,
    gossip::{BroadcastGroup, TcpId},
};
use node_runtime::{
    Chain, GossipConfigInner, NodeError,
    peer_sync::{CandidateFailure, NvStreamCandidates, query_peers},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const C: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const HALF: u64 = 1 << 63;
const TWO_THIRDS: u64 = 0xaaaa_aaaa_aaaa_aaab;

fn config(roots: Vec<Ipv4Addr>) -> GossipConfigInner {
    GossipConfigInner::default_for_chain(Chain::Testnet, roots).unwrap()
}

fn row(ip: Ipv4Addr, flag: bool) -> PeerEntry {
    PeerEntry {
        ip,
        is_validator: flag,
        value: u64::MAX,
    }
}

fn fail(search: &mut NvStreamCandidates, words: &[u64], reply: Vec<PeerEntry>) -> CandidateFailure {
    let mut words = words.iter().copied();
    let result = search
        .attempt(
            || words.next().expect("unexpected random draw"),
            |_, _, _| Err::<(), _>(NodeError::PeerTimeout),
            |_| Ok(reply),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(words.next(), None);
    result
}

#[test]
fn rejection_sampling_and_reshuffle_precede_every_pop() {
    let mut search = NvStreamCandidates::new(&config(vec![A, B, C]));
    // span=3 rejects low product 0xc000.., then 0.5 picks index 1.
    // span=2 rejects low product 0x8000.., then 0.5 picks index 1.
    let quarter = 1 << 62;
    assert_eq!(
        fail(&mut search, &[quarter, HALF, quarter, HALF], vec![]).ip,
        A
    );
    // The queue was [C,B]. A fresh zero swaps it before removal.
    assert_eq!(fail(&mut search, &[0], vec![]).ip, B);
    assert_eq!(fail(&mut search, &[], vec![]).ip, C);
    // Restore from the original order. Both highest indices swap with themselves.
    assert_eq!(fail(&mut search, &[TWO_THIRDS, HALF], vec![]).ip, A);
    assert_eq!(CandidateFailure::RETRY_DELAY, Duration::from_secs(5));
}

#[test]
fn append_uses_final_flags_and_keeps_duplicates_without_an_admission_cap() {
    let mut cfg = config(vec![A, B]);
    cfg.n_gossip_peers = Some(1);
    cfg.reserved_peer_ips = [C].into();
    let mut search = NvStreamCandidates::new(&cfg);
    let first = fail(
        &mut search,
        &[HALF],
        vec![
            row(C, true),
            row(B, false),
            row(A, true),
            row(C, false),
            row(B, true),
        ],
    );
    assert_eq!(first.ip, A);
    assert_eq!(first.discovery.unwrap().unwrap(), 2);
    // [B,A,B]. Another response can append A again.
    assert_eq!(
        fail(&mut search, &[TWO_THIRDS, HALF], vec![row(A, true)]).ip,
        B
    );
    assert_eq!(fail(&mut search, &[TWO_THIRDS, HALF], vec![]).ip, A);
    assert_eq!(fail(&mut search, &[HALF], vec![]).ip, B);
    assert_eq!(fail(&mut search, &[], vec![]).ip, A);
}

#[test]
fn reconnect_shuffles_fixed_roots_again_after_a_successful_handshake() {
    let mut search = NvStreamCandidates::new(&config(vec![A, B]));
    // A fails. The next attempt must still use [B, C] in this search.
    let failure = fail(&mut search, &[HALF], vec![row(C, true)]);
    assert_eq!(failure.ip, A);
    assert_eq!(failure.discovery.unwrap().unwrap(), 1);

    let mut connect = |word| {
        let mut draws = 0;
        let (ip, ()) = search
            .attempt(
                || {
                    draws += 1;
                    word
                },
                |_, _, _| Ok(()),
                |_| panic!("successful greeting should bypass discovery"),
            )
            .unwrap()
            .unwrap();
        (ip, draws)
    };
    assert_eq!(connect(HALF), (B, 1));
    // After channel drain, discard discovered C. A fresh [A, B] selects A.
    assert_eq!(connect(HALF), (A, 1));
    // Even a leftover root must not bypass the next shuffle.
    assert_eq!(connect(0), (B, 1));
}

#[test]
fn empty_snapshot_and_disabled_discovery_do_not_issue_rpcs() {
    let mut cfg = config(vec![A, A]);
    cfg.try_new_peers = false;
    let mut search = NvStreamCandidates::new(&cfg);
    cfg.root_node_ips.clear();
    for _ in 0..2 {
        let failure = search
            .attempt(
                || HALF,
                |_, _, _| Err::<(), _>(NodeError::PeerInconsistentGreeting),
                |_| panic!(),
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.ip, A);
        assert!(failure.discovery.is_none());
    }
    let mut empty = NvStreamCandidates::new(&cfg);
    assert!(
        empty
            .attempt::<()>(|| panic!(), |_, _, _| panic!(), |_| panic!())
            .is_none()
    );
}

#[test]
fn selected_chain_and_live_greeting_reach_connector_before_discovery() {
    for (split, group) in [
        (false, BroadcastGroup::Default),
        (true, BroadcastGroup::SplitClientBlocks),
    ] {
        let mut cfg = config(vec![A]);
        cfg.split_client_blocks = split;
        let mut search = NvStreamCandidates::new(&cfg);
        let selected = search.attempt(
            || panic!(),
            |ip, chain, greeting| {
                assert_eq!((ip, chain), (A, Chain::Testnet));
                assert!(!greeting.send_abci);
                assert_eq!(greeting.id, TcpId::Live);
                assert_eq!(greeting.broadcast_group, group);
                Ok(42)
            },
            |_| panic!(),
        );
        assert_eq!(selected.unwrap().unwrap(), (A, 42));
    }
}

#[test]
fn failed_connector_can_discover_over_loopback_and_retry_after_wrong_variant() {
    let local = Ipv4Addr::LOCALHOST;
    let listener = TcpListener::bind(SocketAddr::from((local, 0))).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let server = std::thread::spawn(move || {
        for reply in [
            GossipRpcResponse::GossipStatus(None),
            GossipRpcResponse::Peers(vec![row(B, true), row(A, false)]),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            assert_eq!(
                stream
                    .recv_limited_bincode::<GossipRpcRequest>(1000)
                    .unwrap(),
                GossipRpcRequest::Peers
            );
            stream.send_bincode(reply).unwrap();
        }
    });
    let mut search = NvStreamCandidates::new(&config(vec![local]));
    for i in 0..2 {
        let failed = search
            .attempt(
                || panic!(),
                |ip, _, _| {
                    assert_eq!(ip, local);
                    Err::<(), _>(NodeError::PeerFull)
                },
                |ip| {
                    assert_eq!(ip, local);
                    query_peers(addr)
                },
            )
            .unwrap()
            .unwrap_err();
        assert!(matches!(failed.error, NodeError::PeerFull));
        let lookup = failed.discovery.unwrap();
        if i == 0 {
            assert!(
                matches!(lookup, Err(NodeError::GossipRpc(s)) if s=="incorrect rpc response variant")
            );
        } else {
            assert_eq!(lookup.unwrap(), 1);
        }
    }
    server.join().unwrap();
    assert_eq!(fail(&mut search, &[], vec![]).ip, B);
}

// The first message is a TcpGreeting. Replies use an independent six-tag
// wire enum. Use raw reply bodies so a symmetric encoder bug cannot hide.
fn exchange(body: Vec<u8>) -> Result<net_utils::FramedTcpStream, CandidateFailure> {
    use net_utils::{FramedTcpStream, gossip::TcpGreeting};
    use std::net::TcpStream;
    let local = Ipv4Addr::LOCALHOST;
    let listener = TcpListener::bind(SocketAddr::from((local, 0))).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let greeting: TcpGreeting = stream.recv_limited_bincode(1000).unwrap();
        assert_eq!(
            greeting,
            TcpGreeting {
                send_abci: false,
                broadcast_group: BroadcastGroup::SplitClientBlocks,
                id: TcpId::Live
            }
        );
        stream.send_bytes(&body, None, None).unwrap();
        if body == [3] {
            stream.send_bytes(&[42], None, None).unwrap();
        }
    });
    let mut cfg = config(vec![local]);
    cfg.split_client_blocks = true;
    let mut search = NvStreamCandidates::new(&cfg);
    let mut queries = 0;
    let response = search
        .attempt_live(
            || panic!(),
            |ip, chain| {
                assert_eq!((ip, chain), (local, Chain::Testnet));
                let socket = TcpStream::connect(addr).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                Ok(FramedTcpStream::new(socket, 10_000, 10_000).unwrap())
            },
            |ip| {
                assert_eq!(ip, local);
                queries += 1;
                Ok(vec![])
            },
        )
        .unwrap();
    server.join().unwrap();
    assert_eq!(queries, usize::from(response.is_err()));
    response.map(|(ip, stream)| {
        assert_eq!(ip, local);
        stream
    })
}

#[test]
fn live_stream_checks_all_six_replies_and_retains_the_next_frame() {
    // Tag 0, empty blob, height 0, hash tag 0, 32 zeros, two empty
    // signature vectors and 32 more zeros.
    for (bytes, error) in [
        (vec![0; 70], NodeError::PeerInconsistentGreeting),
        (vec![1, 1, 2, 3], NodeError::PeerInconsistentGreeting),
        (vec![2], NodeError::PeerNoQuorumL1Hash),
        (vec![4], NodeError::PeerFull),
        (vec![5], NodeError::PeerRateLimit),
    ] {
        assert_eq!(exchange(bytes).unwrap_err().error, error);
    }
    let mut stream = exchange(vec![3]).unwrap();
    assert_eq!(stream.recv_limited_bincode::<u8>(1000).unwrap(), 42);
}

#[test]
fn live_stream_bounds_the_reply_and_decodes_before_selecting_a_variant() {
    for body in [
        vec![],
        vec![0],
        vec![1, 1, 2],
        vec![6],
        vec![0xfb, 3],
        vec![3; 1001],
    ] {
        // Inspect the one-stream error before the connector redials.
        let (frame, _) = net_utils::tcp::encode_frame(&body, 4001).unwrap();
        let (stream, _peer) = scripted_peer(&frame);
        let greeting = net_utils::gossip::TcpGreeting {
            send_abci: false,
            broadcast_group: BroadcastGroup::SplitClientBlocks,
            id: TcpId::Live,
        };
        assert!(matches!(
            NvStreamCandidates::greet_live(stream, greeting),
            Err(NodeError::Gossip(_))
        ));
    }
    assert!(exchange(vec![3; 1000]).is_ok());
    assert!(exchange(vec![0xfb, 3, 0]).is_ok());
}

#[test]
fn live_greeting_stalled_body_exhausts_connector_budget() {
    use net_utils::{FramedTcpStream, gossip::TcpGreeting};
    use std::{io::Write, net::TcpStream};

    let local = Ipv4Addr::LOCALHOST;
    let listener = std::net::TcpListener::bind((local, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    // A longer guard also bounds the unpatched blocking read.
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let (frame, _) = net_utils::tcp::encode_frame(&[3], 4001).unwrap();
    peer.write_all(&frame[..5]).unwrap();
    let mut search = NvStreamCandidates::new(&config(vec![local]));
    let mut socket = Some(socket);
    let failure = search
        .attempt_live(
            || panic!(),
            |_, _| Ok(FramedTcpStream::new(socket.take().unwrap(), 1_000, 1_000).unwrap()),
            |_| Ok(vec![]),
        )
        .unwrap()
        .unwrap_err();
    let greeting: TcpGreeting =
        net_utils::tcp::read_bincode_frame(&mut peer, 1_000, 1_000, Some(1_000)).unwrap();
    assert!(!greeting.send_abci);
    assert_eq!(failure.error, NodeError::PeerTimeout);
}

#[test]
fn expired_exchange_writes_nothing_and_success_restores_socket_limits() {
    use net_utils::{FramedTcpStream, TcpError, gossip::TcpGreeting};
    use std::{io::ErrorKind, net::TcpStream, time::Instant};

    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let probe = socket.try_clone().unwrap();
    let mut stream = FramedTcpStream::new(socket, 1_000, 1_000).unwrap();
    let limits = || {
        (
            probe.read_timeout().unwrap(),
            probe.write_timeout().unwrap(),
        )
    };
    let original = limits();
    let greeting = TcpGreeting {
        send_abci: false,
        broadcast_group: BroadcastGroup::Default,
        id: TcpId::Live,
    };
    net_utils::tcp::write_bincode_frame(&mut peer, 3u8, 4001).unwrap();
    assert!(matches!(
        stream.exchange_until::<_, u8>(42u8, 1_000, Instant::now()),
        Err(TcpError::Write(e)) if e.kind() == ErrorKind::TimedOut
    ));
    let _connected = NvStreamCandidates::greet_live(stream, greeting).unwrap();
    let first: TcpGreeting =
        net_utils::tcp::read_bincode_frame(&mut peer, 1_000, 1_000, Some(1_000)).unwrap();
    assert_eq!(first, greeting);
    assert_eq!(limits(), original);
}

// Supply a raw frame (possibly cut short) then EOF, keeping the peer's
// read half open so we can check which greeting each dial wrote.
fn scripted_peer(bytes: &[u8]) -> (net_utils::FramedTcpStream, std::net::TcpStream) {
    use std::{
        io::Write,
        net::{Shutdown, TcpStream},
    };
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    peer.write_all(bytes).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    (
        net_utils::FramedTcpStream::new(socket, 10_000, 10_000).unwrap(),
        peer,
    )
}

#[test]
fn live_redial_interrupted_then_invalid_then_accepted() {
    use net_utils::gossip::TcpGreeting;
    use std::{io::Read, time::Instant};

    let frame = |body: &[u8]| net_utils::tcp::encode_frame(body, 4001).unwrap().0;
    let accept = frame(&[3]);
    let invalid = frame(&[6]);
    let mut replies = [&accept[..5], &invalid[..], &accept[..]].into_iter();
    let mut peers = Vec::new();
    let mut search = NvStreamCandidates::new(&config(vec![A, B]));
    let mut previous = None;
    let (ip, _stream) = search
        .attempt_live(
            || HALF,
            |ip, chain| {
                assert_eq!((ip, chain), (A, Chain::Testnet));
                if let Some(start) = previous {
                    assert!(Instant::now().duration_since(start) >= Duration::from_secs(2));
                }
                previous = Some(Instant::now());
                let (socket, peer) = scripted_peer(replies.next().unwrap());
                peers.push(peer);
                Ok(socket)
            },
            |_| panic!("discovery during same-peer retry"),
        )
        .unwrap()
        .unwrap();
    assert_eq!(ip, A);
    assert_eq!(peers.len(), 3);
    for (index, mut peer) in peers.into_iter().enumerate() {
        let greeting: TcpGreeting =
            net_utils::tcp::read_bincode_frame(&mut peer, 1_000, 1_000, Some(1_000)).unwrap();
        assert!(!greeting.send_abci);
        assert_eq!(greeting.id, TcpId::Live);
        if index < 2 {
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        }
    }
}

#[test]
fn live_redial_expires_during_third_wait_before_discovery() {
    let start = std::time::Instant::now();
    let mut search = NvStreamCandidates::new(&config(vec![A, B]));
    let mut dials = 0;
    let mut queries = 0;
    let failure = search
        .attempt_live(
            || HALF,
            |ip, chain| {
                assert_eq!((ip, chain), (A, Chain::Testnet));
                dials += 1;
                assert!(dials <= 3);
                Err(NodeError::Gossip("dial interrupted".into()))
            },
            |ip| {
                assert_eq!(ip, A);
                queries += 1;
                Ok(vec![])
            },
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(failure.error, NodeError::PeerTimeout);
    assert_eq!((dials, queries), (3, 1));
    assert!(start.elapsed() >= Duration::from_secs(5));
    assert_eq!(fail(&mut search, &[], vec![]).ip, B);
}

#[cfg(unix)]
#[test]
fn startup_retry_uses_verified_ips_on_the_selected_chain() {
    use bincode_fork::{decode_from_slice, standard};
    use node_runtime::{OVERRIDE_GOSSIP_CONFIG_FILENAME, gossip_config::GossipStartup};
    use std::fs;

    let dir = std::env::temp_dir().join(format!("nv-retry-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    let now = "2026-01-01T00:00:00".parse().unwrap();
    for (chain, name) in [(Chain::Mainnet, "Mainnet"), (Chain::Testnet, "Testnet")] {
        let file = format!(
            r#"{{"chain":"{name}","root_node_ips":[{{"Ip":"{A}"}}],"try_new_peers":true}}"#
        );
        fs::write(&path, file).unwrap();
        let mut source = GossipStartup::for_non_validator(&dir, chain, None);

        // 0x2dd2b3d chooses storage by unique keys. Both inputs have >64 rows.
        for unique in [64u8, 65] {
            let mut wire = vec![1, unique + 2];
            // Peers rows in wire order: Ip tag, octets, verified, connection_count.
            // The final revisions reverse both flags. Counts favor rejected IPs.
            wire.extend([0, 198, 51, 100, 1, 1, 1]);
            wire.extend([0, 192, 0, 2, 99, 0, 2]);
            for last in 1..=unique - 3 {
                wire.extend([0, 203, 0, 113, last, 0, 2]);
            }
            wire.extend([0, 198, 51, 100, 2, 1, 1]);
            wire.extend([0, 198, 51, 100, 1, 0, 2]);
            wire.extend([0, 192, 0, 2, 99, 1, 0]);
            let (reply, used) =
                decode_from_slice::<GossipRpcResponse>(&wire, standard().with_limit_bytes(10_000))
                    .unwrap();
            assert_eq!(used, wire.len());
            let GossipRpcResponse::Peers(rows) = reply else {
                panic!("expected Peers")
            };
            assert_eq!(rows.len(), usize::from(unique));

            // 0x5a866e9 selects verified keys before shuffling. HALF leaves
            // the two in octet order, zero swaps them. No sockets are opened.
            for (word, expected) in [(HALF, [192, 0, 2, 99]), (0, [198, 51, 100, 2])] {
                let mut search = NvStreamCandidates::from_startup_at(&mut source, now);
                let failure = fail(&mut search, &[], rows.clone());
                assert_eq!(failure.ip, A);
                assert_eq!(failure.discovery.unwrap().unwrap(), 2);
                let mut draw = Some(word);
                let selected = search
                    .attempt(
                        || draw.take().unwrap(),
                        |_, network, _| Ok(network),
                        |_| panic!(),
                    )
                    .unwrap()
                    .unwrap();
                assert!(draw.is_none());
                assert_eq!(selected, (Ipv4Addr::from(expected), chain));
            }
        }
    }
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}
