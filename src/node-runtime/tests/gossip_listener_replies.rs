//! RE-012 #115 0x2ad1c80, 0x2ad1d8f and 0x2ad2985.
use net_utils::{
    AbciStreamGreeting as Reply, FramedTcpStream, TcpListener,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use node_runtime::{
    CachedGossipState, Chain, ConnectionRegistry, ConnectionRejectReason as Reject, EvmKvsSource,
    FirewallIps, GossipConfigInner, GossipListener, GossipNext, GossipPeerPolicy, GossipSession,
    GossipSnapshot, NodeError, PeerRejectReason as Limit, peer_sync::NvStreamCandidates,
};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream},
    sync::Mutex,
    time::{Duration, Instant},
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const AGE: Duration = Duration::from_secs(60);

fn request(send_abci: bool) -> TcpGreeting {
    TcpGreeting {
        send_abci,
        broadcast_group: BroadcastGroup::SplitClientBlocks,
        id: TcpId::Live,
    }
}

fn accepted_socket(addr: SocketAddr) -> FramedTcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    FramedTcpStream::new(stream, 4096, 4096).unwrap()
}

fn policy(registry: &mut ConnectionRegistry) -> GossipListener<'_> {
    GossipListener::WithRegistry {
        connections: registry,
        policy: GossipPeerPolicy::Any,
    }
}

fn handshake(
    mut listener: GossipListener<'_>,
    send_abci: bool,
    verify: bool,
    state: bool,
) -> (Result<TcpGreeting, Reject>, Option<Vec<u8>>) {
    let socket = TcpListener::bind((LOCAL, 0).into()).unwrap();
    let wire = TcpStream::connect(socket.local_addr().unwrap()).unwrap();
    wire.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut client = FramedTcpStream::new(wire.try_clone().unwrap(), 4096, 4096).unwrap();
    client.send_bincode(request(send_abci)).unwrap();
    let (mut server, _) = socket.accept().unwrap();
    let mut called = false;
    let result = listener
        .serve_gossip_greeting(
            &mut server,
            |_| verify,
            || {
                called = true;
                GossipSnapshot::from_client_block(Some(&cached("state")))
            },
            || panic!(),
            Instant::now(),
        )
        .unwrap();
    assert_eq!(called, state);
    drop(server);
    // Distinguish a clean close with zero bytes from a timeout, a partial
    // header, or a bad frame.
    let reply =
        (wire.peek(&mut [0u8; 1]).unwrap() != 0).then(|| client.recv_bytes(None, None).unwrap());
    assert_eq!(wire.peek(&mut [0u8; 1]).unwrap(), 0);
    (result.map(|session| session.request), reply)
}

#[test]
fn quorum_then_state_snapshot_then_rate_limit() {
    let mut reg = ConnectionRegistry::new(false, AGE);
    assert_eq!(
        handshake(policy(&mut reg), true, false, false),
        (Err(Reject::NoQuorumYet), Some(vec![2]))
    );
    assert!(reg.is_empty());
    reg.set_quorum(true);
    assert_eq!(
        handshake(policy(&mut reg), true, true, true),
        (Ok(request(true)), Some(vec![1, 1, 2, 3]))
    );
    assert!(reg.disconnect(LOCAL));
    assert_eq!(
        handshake(policy(&mut reg), true, true, false),
        (
            Err(Reject::PeerLimit(Limit::AbciStateRateLimited)),
            Some(vec![5])
        )
    );
    assert!(reg.is_empty());
}

#[test]
fn verification_and_duplicate_failures_do_not_write_rejection_frames() {
    let mut reg = ConnectionRegistry::new(true, AGE);
    assert_eq!(
        handshake(policy(&mut reg), false, false, false),
        (Err(Reject::FailedToVerifyPeer), None)
    );
    for _ in 0..2 {
        assert_eq!(
            handshake(policy(&mut reg), false, true, false),
            (Ok(request(false)), Some(vec![3]))
        );
    }
    assert_eq!(
        handshake(policy(&mut reg), false, true, false),
        (Err(Reject::PeerAlreadyConnected), None)
    );
    assert!(reg.disconnect(LOCAL));
    assert!(reg.disconnect(LOCAL));
    assert!(!reg.disconnect(LOCAL));
}

#[test]
fn client_and_server_keep_live_stream_or_report_peer_full() {
    for full in [false, true] {
        let mut reg = ConnectionRegistry::new(true, AGE);
        let now = Instant::now();
        if full {
            for i in 1..=8 {
                reg.admit_connection(Ipv4Addr::new(192, 0, 2, i), true, true, Duration::ZERO, now)
                    .unwrap();
            }
        }
        let socket = TcpListener::bind((LOCAL, 0).into()).unwrap();
        let addr = socket.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut config =
                GossipConfigInner::default_for_chain(Chain::Mainnet, vec![LOCAL]).unwrap();
            config.split_client_blocks = true;
            config.try_new_peers = false;
            NvStreamCandidates::new(&config)
                .attempt_live(
                    || panic!(),
                    |ip, chain| {
                        assert_eq!((ip, chain), (LOCAL, Chain::Mainnet));
                        Ok(accepted_socket(addr))
                    },
                    |_| panic!(),
                )
                .unwrap()
        });
        let (mut stream, _) = socket.accept().unwrap();
        let result = policy(&mut reg)
            .serve_gossip_greeting(&mut stream, |_| true, || panic!(), || panic!(), now)
            .unwrap();
        if full {
            assert_eq!(result, Err(Reject::PeerLimit(Limit::MaxPeersReached)));
            assert_eq!(
                client.join().unwrap().unwrap_err().error,
                NodeError::PeerFull
            );
            assert!(!reg.is_connected(LOCAL));
        } else {
            assert_eq!(
                result,
                Ok(GossipSession {
                    request: request(false),
                    next: GossipNext::Stream
                })
            );
            let (_, mut peer) = client.join().unwrap().unwrap();
            stream.send_bytes(&[42], None, None).unwrap();
            assert_eq!(peer.recv_bytes(None, None).unwrap(), vec![42]);
            assert!(reg.disconnect(LOCAL));
        }
    }
}

#[test]
fn missing_membership_has_same_wire_tag_as_capacity() {
    let mut reg = ConnectionRegistry::new(true, AGE);
    let restricted = GossipListener::WithRegistry {
        connections: &mut reg,
        policy: GossipPeerPolicy::Restricted {
            chain: Chain::Mainnet,
            firewall_validators: &FirewallIps::default(),
            sentries: &BTreeSet::new(),
        },
    };
    assert_eq!(
        handshake(restricted, false, true, false),
        (
            Err(Reject::PeerLimit(Limit::NotValidatorOrSentry)),
            Some(vec![4])
        )
    );
    assert!(reg.is_empty());
}

#[test]
fn failed_reply_releases_only_the_latest_claim() {
    let now = Instant::now();
    let mut reg = ConnectionRegistry::new(true, AGE);
    reg.admit_connection(LOCAL, true, true, Duration::ZERO, now)
        .unwrap();
    let socket = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let mut client = accepted_socket(socket.local_addr().unwrap());
    client.send_bincode(request(false)).unwrap();
    let (server, _) = socket.accept().unwrap();
    server.shutdown(Shutdown::Write).unwrap();
    let mut server = FramedTcpStream::new(server, 4096, 4096).unwrap();
    assert!(
        policy(&mut reg)
            .serve_gossip_greeting(&mut server, |_| true, || panic!(), || panic!(), now)
            .is_err()
    );
    assert!(reg.disconnect(LOCAL));
    assert!(!reg.disconnect(LOCAL));
}

fn cached(directory: &str) -> CachedGossipState {
    CachedGossipState {
        source: EvmKvsSource {
            directory: directory.to_owned(),
            word: u64::MAX,
        },
        greeting: Reply::Kind1 {
            field0: 1,
            field1: 2,
            field2: 3,
        }
        .into(),
    }
}

#[test]
fn snapshots_share_the_greeting_but_own_their_directory() {
    use std::sync::Arc;
    let entry = cached("δ/");
    let mut first = GossipSnapshot::from_client_block(Some(&entry));
    let second = GossipSnapshot::from_client_block(Some(&entry));
    assert!(Arc::ptr_eq(&first.greeting, &entry.greeting));
    assert!(Arc::ptr_eq(&second.greeting, &first.greeting));
    assert_eq!(Arc::strong_count(&entry.greeting), 3);
    first.source.as_mut().unwrap().directory.clear();
    assert_eq!(second.source.as_ref(), Some(&entry.source));
    assert_eq!(entry.source.directory, "δ/");
    assert_eq!(entry.source.evm_state_path(), "δ//EvmState");
    assert_eq!(first.source.as_ref().unwrap().evm_state_path(), "/EvmState");
    assert_eq!(cached("db").source.evm_state_path(), "db/EvmState");
    drop((first, second));
    assert_eq!(Arc::strong_count(&entry.greeting), 1);

    let a = GossipSnapshot::from_client_block(None);
    let b = GossipSnapshot::from_client_block(None);
    assert_eq!(*a.greeting, Reply::Kind2);
    assert!(!Arc::ptr_eq(&a.greeting, &b.greeting));
    assert_eq!(a.source, None);
}

#[test]
fn missing_state_after_admission_sends_tag_two_and_releases_the_claim() {
    let mut reg = ConnectionRegistry::new(true, AGE);
    let socket = TcpListener::bind((LOCAL, 0).into()).unwrap();
    let mut client = accepted_socket(socket.local_addr().unwrap());
    client.send_bincode(request(true)).unwrap();
    let (mut server, _) = socket.accept().unwrap();
    let session = policy(&mut reg)
        .serve_gossip_greeting(
            &mut server,
            |_| true,
            || GossipSnapshot::from_client_block(None),
            || panic!(),
            Instant::now(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(session.next, GossipNext::Close);
    assert!(reg.is_empty());
    assert_eq!(client.recv_bytes(None, None).unwrap(), [2]);
    // This path charged the quota before it discovered the missing snapshot.
    assert_eq!(
        handshake(policy(&mut reg), true, true, false).1,
        Some(vec![5])
    );
}

#[test]
fn replica_live_reply_carries_three_distinct_varints() {
    let socket = TcpListener::bind((LOCAL, 0).into()).unwrap();
    let mut client = accepted_socket(socket.local_addr().unwrap());
    client.send_bincode(request(false)).unwrap();
    let (mut server, _) = socket.accept().unwrap();
    let session = GossipListener::WithoutRegistry
        .serve_gossip_greeting(
            &mut server,
            |_| panic!(),
            || panic!(),
            || [251, 2, 65536],
            Instant::now(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(session.next, GossipNext::Stream);
    assert_eq!(
        client.recv_bytes(None, None).unwrap(),
        [1, 251, 251, 0, 2, 252, 0, 0, 1, 0]
    );
}

#[test]
fn evm_handoff_uses_listener_role_even_for_an_empty_directory() {
    for registered in [true, false] {
        for group in [BroadcastGroup::Default, BroadcastGroup::SplitClientBlocks] {
            let mut reg = ConnectionRegistry::new(true, AGE);
            let mut listener = if registered {
                policy(&mut reg)
            } else {
                GossipListener::WithoutRegistry
            };
            let request = TcpGreeting {
                broadcast_group: group,
                ..request(true)
            };
            let entry = cached("");
            let socket = TcpListener::bind((LOCAL, 0).into()).unwrap();
            let mut client = accepted_socket(socket.local_addr().unwrap());
            client.send_bincode(request).unwrap();
            let (mut server, _) = socket.accept().unwrap();
            let session = listener
                .serve_gossip_greeting(
                    &mut server,
                    |_| true,
                    || GossipSnapshot::from_client_block(Some(&entry)),
                    || panic!(),
                    Instant::now(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(session.request, request);
            assert_eq!(
                session.next,
                GossipNext::SendEvmKvs {
                    source: entry.source,
                    close_after: registered
                }
            );
            assert_eq!(reg.disconnect(LOCAL), registered);
            assert_eq!(client.recv_bytes(None, None).unwrap(), [1, 1, 2, 3]);
        }
    }
}

#[test]
fn registered_connection_age_and_replica_deadline_are_distinct() {
    let mut reg = ConnectionRegistry::for_gossip(true);
    let now = Instant::now();
    let day = Duration::from_secs(86_400);
    assert_eq!(policy(&mut reg).handle_timeout(), day);
    assert_eq!(
        GossipListener::WithoutRegistry.handle_timeout(),
        Duration::from_secs(10_000_000_000)
    );
    reg.admit_connection(LOCAL, true, true, Duration::ZERO, now)
        .unwrap();
    assert!(
        reg.evict_expired(now + day - Duration::from_nanos(1))
            .is_empty()
    );
    assert_eq!(reg.evict_expired(now + day), [LOCAL]);
    assert!(reg.is_empty());
}

#[test]
fn evm_pages_and_done_follow_the_greeting_on_the_admitted_stream() {
    use node_runtime::bincode_fork::ByteVec;

    for (registered, shared) in [(true, false), (true, true), (false, false)] {
        let mut reg = ConnectionRegistry::for_gossip(true);
        let shared_reg = Mutex::new(ConnectionRegistry::for_gossip(true));
        let mut listener = if shared {
            GossipListener::WithSharedRegistry {
                connections: &shared_reg,
                policy: GossipPeerPolicy::Any,
            }
        } else if registered {
            policy(&mut reg)
        } else {
            GossipListener::WithoutRegistry
        };
        let socket = TcpListener::bind((LOCAL, 0).into()).unwrap();
        let mut client = accepted_socket(socket.local_addr().unwrap());
        client.send_bincode(request(true)).unwrap();
        let (mut server, _) = socket.accept().unwrap();
        let session = listener
            .serve_gossip_greeting(
                &mut server,
                |_| true,
                || GossipSnapshot::from_client_block(Some(&cached("data/"))),
                || panic!(),
                Instant::now(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(shared_reg.lock().unwrap().is_connected(LOCAL), shared);

        let mut keys = vec![];
        let next = listener
            .finish_gossip_snapshot(
                &mut server,
                session,
                |path| {
                    assert_eq!(path, "data//EvmState");
                    Ok(|start: Option<&[u8]>| {
                        keys.push(start.map(<[u8]>::to_vec));
                        match start {
                            None => vec![
                                Ok((ByteVec(vec![]), ByteVec(vec![255]))),
                                Ok((ByteVec(vec![9, 8]), ByteVec(vec![7; 251]))),
                            ],
                            Some([9, 8]) => vec![Ok((ByteVec(vec![9, 8]), ByteVec(vec![7; 251])))],
                            _ => panic!(),
                        }
                    })
                },
                |_| panic!(),
            )
            .unwrap();

        assert_eq!(keys, [None, Some(vec![9, 8])]);
        assert_eq!(next.request, request(true));
        assert_eq!(
            next.next,
            if registered {
                GossipNext::Close
            } else {
                GossipNext::Stream
            }
        );
        assert!(shared_reg.lock().unwrap().is_empty());
        assert!(reg.is_empty());
        assert_eq!(client.recv_bytes(None, None).unwrap(), [1, 1, 2, 3]);
        let mut expected = vec![0, 2, 0, 1, 255, 2, 9, 8, 251, 251, 0];
        expected.extend([7; 251]);
        assert_eq!(client.recv_bytes(None, None).unwrap(), expected);
        assert_eq!(client.recv_bytes(None, None).unwrap(), [1]);
        if !registered {
            server.send_bytes(&[42], None, None).unwrap();
            assert_eq!(client.recv_bytes(None, None).unwrap(), [42]);
        }
    }
}

#[test]
fn empty_scan_ends_immediately_and_scan_error_sends_no_partial_page() {
    use node_runtime::bincode_fork::ByteVec;
    for fail in [false, true] {
        let mut reg = ConnectionRegistry::for_gossip(true);
        let now = Instant::now();
        reg.admit_connection(LOCAL, true, true, Duration::ZERO, now)
            .unwrap();
        let mut listener = policy(&mut reg);
        let socket = TcpListener::bind((LOCAL, 0).into()).unwrap();
        let wire = TcpStream::connect(socket.local_addr().unwrap()).unwrap();
        wire.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut client = FramedTcpStream::new(wire.try_clone().unwrap(), 4096, 4096).unwrap();
        client.send_bincode(request(true)).unwrap();
        let (mut server, _) = socket.accept().unwrap();
        let session = listener
            .serve_gossip_greeting(
                &mut server,
                |_| true,
                || GossipSnapshot::from_client_block(Some(&cached("data"))),
                || panic!(),
                now,
            )
            .unwrap()
            .unwrap();
        let outcome = listener.finish_gossip_snapshot(
            &mut server,
            session,
            |_| {
                Ok(|start: Option<&[u8]>| {
                    assert!(start.is_none());
                    if fail {
                        vec![
                            Ok((ByteVec(vec![1]), ByteVec(vec![]))),
                            Err("read".to_string()),
                        ]
                    } else {
                        vec![]
                    }
                })
            },
            |_| panic!(),
        );
        drop(server);
        assert_eq!(client.recv_bytes(None, None).unwrap(), [1, 1, 2, 3]);
        if fail {
            assert_eq!(outcome, Err(NodeError::EvmKvsWrite("read".into())));
        } else {
            assert_eq!(outcome.unwrap().next, GossipNext::Close);
            assert_eq!(client.recv_bytes(None, None).unwrap(), [1]);
        }
        assert_eq!(wire.peek(&mut [0; 1]).unwrap(), 0);
        assert!(reg.disconnect(LOCAL));
        assert!(!reg.disconnect(LOCAL));
    }
}
