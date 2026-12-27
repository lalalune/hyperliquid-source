#![cfg(target_os = "linux")]
//! Offline loopback verification for `#11360` peer limits, port 4001 gossip
//! rejection greetings, and non-blocking slow-peer failover in `Follower` and
//! `QcFollower`.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::loopback_sync::{ClientBlocksPeer, ClientBlocksServer, Follower, QcFollower, serve};
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
use net_utils::{
    AbciStreamGreeting, ClientBlocksError, FramedTcpStream, GossipRpcRequest, GossipRpcResponse,
    TcpError,
};
use socket2::{Domain, Socket, Type};

mod node_processes;
use node_processes::{Dir, answer_dial_back, cluster, extend, genesis, ip};

fn block(height: u64, payload: u8) -> NodeBlock {
    NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload: vec![payload],
        evm_kvs_writes: vec![(height.to_le_bytes().to_vec(), vec![payload])],
    }
}

fn framed(stream: TcpStream) -> FramedTcpStream {
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    FramedTcpStream::new(stream, 1 << 20, 1 << 20).unwrap()
}

fn connect_from(source: Ipv4Addr, target: Ipv4Addr, port: u16) -> TcpStream {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket.bind(&SocketAddrV4::new(source, 0).into()).unwrap();
    socket
        .connect(&SocketAddrV4::new(target, port).into())
        .unwrap();
    socket.into()
}

/// The listener refuses a third connection of one peer, and a handler returns its permit
/// after it has closed the stream. So a request that follows others can be refused before
/// it is read. Only that case is tried again.
fn send_rpc_from(source: Ipv4Addr, target: Ipv4Addr, request: GossipRpcRequest) -> GossipRpcResponse {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let mut client = framed(connect_from(source, target, 4002));
        let reply = client.send_bincode(request.clone()).and_then(|()| client.recv_limited_bincode(1 << 20));
        match reply {
            Ok(reply) => return reply,
            Err(TcpError::Write(e) | TcpError::Read(e))
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof
                )
                    && Instant::now() < end =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

/// Bind a silent peer that accepts TCP on the given ports, counts accepted
/// connections, and holds them open without sending any bytes.
fn spawn_silent_peer(ports: &[SocketAddrV4]) -> (Vec<SocketAddrV4>, Arc<AtomicUsize>) {
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut bound = Vec::with_capacity(ports.len());
    for &addr in ports {
        let listener = TcpListener::bind(addr).unwrap();
        let local = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(_) => unreachable!(),
        };
        bound.push(local);
        let accepted = Arc::clone(&accepted);
        thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                accepted.fetch_add(1, Ordering::Relaxed);
                held.push(stream);
            }
        });
    }
    (bound, accepted)
}

#[test]
fn gossip_rpc_range_and_rate_limits_return_node_115_errors() {
    let dir = Dir::new("rpc-limits");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0.join("data")).unwrap();
    for h in 1..=5 {
        engine.apply_block(block(h, 0x11)).unwrap();
    }
    engine.persist_checkpoint().unwrap();
    let engine = Arc::new(RwLock::new(engine));
    let server_ip = ip(71);
    let _relay = serve(server_ip, &engine).unwrap();

    // 1. Unknown non-127.0.0.1 loopback peer gets PeerOnlyRequest (`0x5a5dc16`).
    let reply = send_rpc_from(
        ip(72),
        server_ip,
        GossipRpcRequest::ClientBlocks {
            start_height: 1,
            end_height: 1,
        },
    );
    assert!(
        matches!(
            reply,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::PeerOnlyRequest))
        ),
        "{reply:?}"
    );

    // 2. Exact 127.0.0.1 is admitted; check #115 range error ordering & bounds.
    let localhost = Ipv4Addr::LOCALHOST;
    let invalid = send_rpc_from(
        localhost,
        server_ip,
        GossipRpcRequest::ClientBlocks {
            start_height: 5,
            end_height: 2,
        },
    );
    assert!(
        matches!(
            invalid,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::InvalidRange {
                start_round: 5,
                end_round: 2,
            }))
        ),
        "{invalid:?}"
    );

    // Span 100 >= MAX_CLIENT_BLOCK_ROUNDS (100) -> RangeTooLarge.
    let too_large = send_rpc_from(
        localhost,
        server_ip,
        GossipRpcRequest::ClientBlocks {
            start_height: 1,
            end_height: 101,
        },
    );
    assert!(
        matches!(
            too_large,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::RangeTooLarge))
        ),
        "{too_large:?}"
    );

    // Bounds checks: RoundTooSmall & RoundTooLarge.
    let too_small = send_rpc_from(
        localhost,
        server_ip,
        GossipRpcRequest::ClientBlocks {
            start_height: 0,
            end_height: 1,
        },
    );
    assert!(
        matches!(
            too_small,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::RoundTooSmall {
                start_round: 0,
                first_parent_round: 0,
            }))
        ),
        "{too_small:?}"
    );

    let beyond_max = send_rpc_from(
        localhost,
        server_ip,
        GossipRpcRequest::ClientBlocks {
            start_height: 1,
            end_height: 9,
        },
    );
    assert!(
        matches!(
            beyond_max,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::RoundTooLarge {
                end_round: 9,
                max_round: 5,
            }))
        ),
        "{beyond_max:?}"
    );

    // 3. Block quota of GossipLimits: 10,000 blocks in one UTC minute.
    //    101 requests of 100 blocks each (1..=100) cross 10,000 -> RateLimited.
    //    The count starts again if a minute ends meanwhile, so allow for two minutes.
    let mut saw_rate_limited = false;
    for _ in 0..210 {
        let reply = send_rpc_from(
            localhost,
            server_ip,
            GossipRpcRequest::ClientBlocks {
                start_height: 1,
                end_height: 100,
            },
        );
        if matches!(
            reply,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::RateLimited))
        ) {
            saw_rate_limited = true;
            break;
        }
    }
    assert!(saw_rate_limited, "expected ClientBlocksError::RateLimited after >10,000 blocks");
}

#[test]
fn gossip_4001_sends_node_115_rejection_greetings() {
    let cluster = cluster();
    let dir = genesis("gossip-reject", &cluster);
    let engine = Arc::new(RwLock::new(dir.open()));
    let server_ip = ip(73);
    let client_node = 74u8;
    let client_ip = ip(client_node);

    // Answer dial-back on client_ip:4002 and client_ip:4001 so #115 verify_peer passes.
    answer_dial_back(client_node);
    let _relay = serve(server_ip, &engine).unwrap();

    let send_abci_greeting = || {
        let mut s = framed(connect_from(client_ip, server_ip, 4001));
        s.send_bincode(TcpGreeting {
            send_abci: true,
            broadcast_group: BroadcastGroup::Default,
            id: TcpId::Live,
        })
        .unwrap();
        s.recv_limited_bincode::<AbciStreamGreeting>(4096).unwrap()
    };

    // 1. Before any verified client block exists, port 4001 replies Kind2 (NoQuorumYet)
    //    without charging the ABCI state rate-limit counter (`0x2ad1c80`).
    for attempt in 0..2 {
        let reply = send_abci_greeting();
        assert!(
            matches!(reply, AbciStreamGreeting::Kind2),
            "attempt {attempt}: expected NoQuorumYet (Kind2), got {reply:?}"
        );
    }

    // 2. Apply one verified QC block so quorum=true. Now the first send_abci=true
    //    greeting passes NoQuorumYet, charges the 10-minute ABCI rate limit, and returns
    //    Kind2 (no state snapshot cached); the second immediately returns Kind5
    //    (AbciStateRateLimited, `0x2ad1d8f`).
    let (clients, _) =
        cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![b"tx-1".to_vec()]], &[0, 1, 2]);
    {
        let mut eng = engine.write().unwrap();
        eng.apply_verified_clients(clients, &cluster.execution())
            .unwrap();
        eng.persist_checkpoint().unwrap();
    }

    let first = send_abci_greeting();
    assert!(
        matches!(first, AbciStreamGreeting::Kind2),
        "first post-quorum send_abci greeting should be admitted (no snapshot => Kind2), got {first:?}"
    );
    let second = send_abci_greeting();
    assert!(
        matches!(second, AbciStreamGreeting::Kind5),
        "second rapid send_abci greeting should return AbciStateRateLimited (Kind5), got {second:?}"
    );

    // 3. A live stream greeting (send_abci=false) from a verified peer is still admitted (Kind3).
    let mut live_stream = framed(connect_from(client_ip, server_ip, 4001));
    live_stream
        .send_bincode(TcpGreeting {
            send_abci: false,
            broadcast_group: BroadcastGroup::Default,
            id: TcpId::Live,
        })
        .unwrap();
    let live_reply: AbciStreamGreeting = live_stream.recv_limited_bincode(4096).unwrap();
    assert!(
        matches!(live_reply, AbciStreamGreeting::Kind3),
        "expected admitted live stream (Kind3), got {live_reply:?}"
    );
}

#[test]
fn stalled_peer_does_not_delay_follower_sync_from_healthy_peer() {
    let seed_dir = Dir::new("failover-seed");
    let mut seed_engine =
        NodeEngine::open_or_restore(ChainName::Testnet, &seed_dir.0.join("data")).unwrap();
    for h in 1..=4 {
        seed_engine.apply_block(block(h, 0x22)).unwrap();
    }
    seed_engine.persist_checkpoint().unwrap();
    let expected_root_4 = seed_engine.abci_state_root();
    let seed_engine = Arc::new(RwLock::new(seed_engine));

    let slow_ip = ip(75);
    let good_ip = ip(76);
    let (_slow_addrs, slow_accepts) = spawn_silent_peer(&[
        SocketAddrV4::new(slow_ip, 3999),
        SocketAddrV4::new(slow_ip, 4002),
    ]);
    let _relay = serve(good_ip, &seed_engine).unwrap();

    let follower_dir = Dir::new("failover-follower");
    let follower_engine = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Testnet, &follower_dir.0.join("data")).unwrap(),
    ));
    // Put the silent/stalled peer FIRST; previously this blocked for READ_TIMEOUT (5 s).
    let mut follower = Follower::new(Arc::clone(&follower_engine), vec![slow_ip, good_ip]);

    let t0 = Instant::now();
    follower.poll().unwrap();
    let first_elapsed = t0.elapsed();
    assert_eq!(follower_engine.read().unwrap().latest_height(), 4);
    assert_eq!(follower_engine.read().unwrap().abci_state_root(), expected_root_4);
    assert!(
        first_elapsed < Duration::from_millis(2500),
        "first poll stalled on silent peer: {first_elapsed:?}"
    );
    assert_eq!(slow_accepts.load(Ordering::Relaxed), 1);

    // Advance healthy peer to height 5; second poll must skip the already-in-flight
    // silent peer (still exactly 1 accepted connection) and sync promptly.
    let expected_root_5 = {
        let mut eng = seed_engine.write().unwrap();
        eng.apply_block(block(5, 0x33)).unwrap();
        eng.persist_checkpoint().unwrap();
        eng.abci_state_root()
    };
    let t1 = Instant::now();
    follower.poll().unwrap();
    let second_elapsed = t1.elapsed();
    assert_eq!(follower_engine.read().unwrap().latest_height(), 5);
    assert_eq!(follower_engine.read().unwrap().abci_state_root(), expected_root_5);
    assert_eq!(
        slow_accepts.load(Ordering::Relaxed),
        1,
        "second poll should not open a duplicate socket to an in-flight silent peer"
    );
    assert!(
        second_elapsed < Duration::from_millis(2500),
        "second poll stalled on in-flight silent peer: {second_elapsed:?}"
    );
}

#[test]
fn stalled_peer_does_not_delay_qc_follower_sync_from_healthy_peer() {
    let cluster = cluster();
    let seed_dir = genesis("qc-failover-seed", &cluster);
    let (root3, _clients, qc3) = extend(
        &seed_dir,
        &cluster,
        cluster.genesis_qc(),
        vec![
            vec![b"qc-1".to_vec()],
            vec![b"qc-2".to_vec()],
            vec![b"qc-3".to_vec()],
        ],
    );
    let seed_engine = Arc::new(RwLock::new(seed_dir.open()));
    let good_server = ClientBlocksServer::bind(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &seed_engine,
    )
    .unwrap();
    let (silent_addrs, silent_accepts) = spawn_silent_peer(&[
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
    ]);
    let silent_peer = ClientBlocksPeer {
        gossip_rpc: silent_addrs[0],
        abci_stream: silent_addrs[1],
    };

    let follower_dir = genesis("qc-failover-follower", &cluster);
    let follower_engine = Arc::new(RwLock::new(follower_dir.open()));
    let consensus = Arc::new(Mutex::new(cluster.execution()));
    // Silent peer listed BEFORE healthy QC server.
    let mut qc_follower = QcFollower::new(
        Arc::clone(&follower_engine),
        consensus,
        vec![silent_peer, good_server.peer()],
    );

    let t0 = Instant::now();
    qc_follower.poll().unwrap();
    let first_elapsed = t0.elapsed();
    assert_eq!(follower_engine.read().unwrap().latest_height(), 3);
    assert_eq!(follower_engine.read().unwrap().abci_state_root_hex(), root3);
    assert!(
        first_elapsed < Duration::from_millis(2500),
        "QC follower first poll stalled on silent peer: {first_elapsed:?}"
    );
    assert_eq!(silent_accepts.load(Ordering::Relaxed), 1);

    // Advance QC seed to height 4; second poll must skip the in-flight silent peer
    // (still 1 accepted connection) and finish far below the 5 s READ_TIMEOUT.
    let (clients4, _) = cluster.build_qc_chain(qc3, vec![vec![b"qc-4".to_vec()]], &[0, 1, 2]);
    let root4 = {
        let mut eng = seed_engine.write().unwrap();
        eng.apply_verified_clients(clients4, &cluster.execution())
            .unwrap();
        eng.persist_checkpoint().unwrap();
        eng.abci_state_root_hex()
    };
    let t1 = Instant::now();
    qc_follower.poll().unwrap();
    let second_elapsed = t1.elapsed();
    assert_eq!(follower_engine.read().unwrap().latest_height(), 4);
    assert_eq!(follower_engine.read().unwrap().abci_state_root_hex(), root4);
    assert_eq!(
        silent_accepts.load(Ordering::Relaxed),
        1,
        "QC second poll should not open a duplicate socket to an in-flight silent peer"
    );
    assert!(
        second_elapsed < Duration::from_millis(2500),
        "QC follower second poll stalled on in-flight silent peer: {second_elapsed:?}"
    );
}

#[test]
fn gossip_records_the_remote_ip_before_receiving_any_greeting() {
    use node115_staking::{
        delegation::ActiveValidatorStake,
        snapshot::{history::HistoryRows, membership::StakeRow},
    };
    use std::fs;

    // A nonempty epoch selects the staked loopback listener. No block or
    // validator signatures are needed for the pre-quorum reply.
    let dir = Dir::new("gossip-accept");
    let mut engine = dir.open();
    let stake = ActiveValidatorStake {
        epoch_min_stake: 7,
        current_stake: 9,
    };
    let row = StakeRow {
        limit: None,
        active: [([1; 20], stake)].into(),
    };
    engine.epochs_mut().history.rows = HistoryRows::Ring([(0, row)].into());
    let server = ip(77);
    let client = ip(78);
    let _relay = serve(server, &Arc::new(RwLock::new(engine))).unwrap();
    let mut socket = framed(connect_from(client, server, 4001));

    // The first write flushes even at the default hourly log cadence.
    let hourly = dir.0.join("data/node_logs/gossip_connections/hourly");
    let deadline = Instant::now() + Duration::from_secs(3);
    let event = 'wait: loop {
        for day in fs::read_dir(&hourly).unwrap() {
            for path in fs::read_dir(day.unwrap().path()).unwrap() {
                let data = fs::read_to_string(path.unwrap().path()).unwrap();
                if let Some((line, _)) = data.split_once('\n') {
                    let (_, event): (String, serde_json::Value) =
                        serde_json::from_str(line).unwrap();
                    break 'wait event;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "no connection event before greeting"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        event,
        serde_json::json!(["handle_stream_connection", client.to_string()])
    );
    socket
        .send_bincode(TcpGreeting {
            send_abci: true,
            broadcast_group: BroadcastGroup::Default,
            id: TcpId::Live,
        })
        .unwrap();
    let reply = socket
        .recv_limited_bincode::<AbciStreamGreeting>(4096)
        .unwrap();
    assert!(matches!(reply, AbciStreamGreeting::Kind2));
}
