//! INFERRED #115 RE-012-peer-ingress. Loopback startup through the first
//! live batch. Only this test supplies the synthetic startup vote outcome.
use super::*;
use hl_node::client_block_sync::{client_block_digest, encode_client_blocks_reply};
use net_utils::{
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
    tcp::{read_frame, write_bincode_frame, write_frame},
};
use node115_replay_wire_encoder::encode_replay_block;
use std::{io::Read, net::TcpListener, thread};

#[allow(dead_code)]
#[path = "../../../../tests/qc_cluster/mod.rs"]
mod qc_cluster;
use qc_cluster::TestCluster;
#[path = "../../../../tests/qc_cluster/named.rs"]
mod named;

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                return s;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("missing connection: {e}"),
        }
    }
}

// INFERRED #115 RE-012-peer-ingress. A full root may still answer Peers
// and Status. The selected address must make an independent greeting.
fn decline(listener: &TcpListener, state: bool, limited: bool) {
    let mut socket = accept(listener);
    let hello: TcpGreeting = read_bincode_frame(&mut socket, 1000, 1000, Some(1000)).unwrap();
    assert_eq!(hello.send_abci, state);
    let reply = if limited {
        AbciStreamGreeting::Kind5
    } else {
        AbciStreamGreeting::Kind4
    };
    write_bincode_frame(&mut socket, reply, 4001).unwrap();
}

fn refer(listener: &TcpListener, ip: Ipv4Addr) {
    let mut socket = accept(listener);
    assert_eq!(read_frame(&mut socket, 100, 100).unwrap().0, [1]);
    let reply = net_utils::GossipRpcResponse::Peers(vec![net_utils::PeerEntry {
        ip,
        is_validator: true,
        value: 0,
    }]);
    write_bincode_frame(&mut socket, reply, 4002).unwrap();
}

#[test]
fn state_retry_expires_inside_the_delay_and_keeps_local_limits_terminal() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let req = CatchUpRequest {
        peer: std::net::SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            listener.local_addr().unwrap().port(),
        ),
        greeting: TcpGreeting {
            send_abci: true,
            broadcast_group: BroadcastGroup::Default,
            id: TcpId::Live,
        },
        timeout: Duration::from_millis(750),
        reply_limit: 128,
    };
    for oversize in [false, true] {
        let start = Instant::now();
        let result = thread::scope(|scope| {
            scope.spawn(|| {
                let mut socket = accept(&listener);
                let hello: TcpGreeting =
                    read_bincode_frame(&mut socket, 1000, 1000, Some(1000)).unwrap();
                assert_eq!(hello, req.greeting);
                if oversize {
                    socket.write_all(&[0, 0, 0, 129, 0]).unwrap();
                }
            });
            exchange(req, &callbacks::Listeners::default())
        });
        let elapsed = start.elapsed();
        let error = result.err().expect("missing state reply");
        println!("oversize={oversize} elapsed={elapsed:?} error={error}");
        if oversize {
            assert!(error.to_string().contains("over limit"));
        } else {
            assert!(matches!(error, NodeError::PeerTimeout));
            assert!(elapsed >= req.timeout);
            assert!(elapsed < Duration::from_secs(2));
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn published_snapshot_releases_the_state_socket_before_verifying_a_live_gap() {
    #[cfg(target_os = "linux")]
    let (ip, bind) = (
        Ipv4Addr::new(127, 0, 0, 82),
        Some(Ipv4Addr::new(127, 0, 0, 83)),
    );
    #[cfg(not(target_os = "linux"))]
    let (ip, bind) = (Ipv4Addr::LOCALHOST, None);
    let stream = TcpListener::bind((ip, 4001)).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    let release = release::Release::authenticate(
        Chain::Mainnet,
        115,
        include_bytes!("../../../../../../artifacts/node/115/node_metadata.json").to_vec(),
    )
    .unwrap();
    let (checkpoint, cluster) = named::checkpoint(BLOB);
    let bytes = checkpoint.encode().unwrap();
    let (clients, qc) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"one".to_vec()], vec![b"two".to_vec()]],
        &[0, 1, 2, 3, 4],
    );
    let live = encode_replay_block(&clients[1].block, Some(&clients[1].attachments)).unwrap();
    let last = format_hex_32(&client_block_digest(&clients[1].block.header));
    let (next, _) = cluster.build_qc_chain(qc, vec![vec![]], &[0, 1, 2, 3, 4]);
    let following = encode_replay_block(&next[0].block, Some(&next[0].attachments)).unwrap();
    let out = std::env::temp_dir().join(format!("hl-handoff-{}", std::process::id()));
    let mut cases = vec!["stale", "bad-parent", "valid", "two"];
    if bind.is_some() {
        cases.extend(["cached", "fresh", "limited", "bad-referral"]);
    }
    for fault in cases {
        let cached = matches!(fault, "cached" | "limited" | "bad-referral");
        let discovery = cached || fault == "fresh";
        let root = if discovery { Ipv4Addr::new(127, 0, 0, 84) } else { ip };
        let mut config = GossipConfigInner::default_for_chain(Chain::Mainnet, vec![root]).unwrap();
        config.split_client_blocks = true;
        config.try_new_peers = discovery;
        let extra = discovery.then(|| {
            (TcpListener::bind((root, 4001)).unwrap(), TcpListener::bind((root, 4002)).unwrap())
        });
        let (root_stream, root_rpc) = extra.as_ref().map_or((&stream, &rpc), |(s, r)| (s, r));
        let count = NonZeroU64::new(if matches!(fault, "two" | "cached") { 2 } else { 1 }).unwrap();
        let state = admitted_at(&bytes, 11);
        let linked = state.l1_hash;
        let expected = format_hex_32(&state.abci_digest);
        let mut output = Vec::new();
        let result = thread::scope(|scope| {
            scope.spawn(|| {
                if fault == "valid" {
                    let mut lost = accept(&stream);
                    let hello: TcpGreeting =
                        read_bincode_frame(&mut lost, 1000, 1000, Some(1000)).unwrap();
                    assert!(hello.send_abci);
                    lost.write_all(&[0, 0, 0, 8, 0, 0]).unwrap();
                    drop(lost);
                    if let Some(local) = bind {
                        // The same selected peer can still perform the return
                        // check while the outgoing connection is replaced.
                        let reply = crate::observe::rpc(local, Some(ip), net_utils::GossipRpcRequest::Peers).unwrap();
                        assert!(matches!(reply, net_utils::GossipRpcResponse::Peers(rows) if rows.is_empty()));
                    }
                }
                if cached {
                    decline(root_stream, true, false);
                    refer(root_rpc, ip);
                }
                let mut initial = accept(if cached { &stream } else { root_stream });
                let greeting: TcpGreeting =
                    read_bincode_frame(&mut initial, 1000, 1000, Some(1000)).unwrap();
                assert_eq!(
                    greeting,
                    TcpGreeting {
                        send_abci: true,
                        broadcast_group: BroadcastGroup::Default,
                        id: TcpId::Live
                    }
                );
                write_bincode_frame(
                    &mut initial,
                    AbciStreamGreeting::Kind0 {
                        blob: state.serialized_state,
                        height: state.height,
                        hash: state.hash,
                    },
                    4001,
                )
                .unwrap();
                write_bincode_frame(&mut initial, row(), 4001).unwrap();
                write_bincode_frame(&mut initial, EvmKvsMsg::Done, 4001).unwrap();
                assert_eq!(initial.read(&mut [0]).unwrap(), 0);
                let mut status = accept(root_rpc);
                assert_eq!(read_frame(&mut status, 100, 100).unwrap().0, [2]);
                if let Some(local) = bind {
                    // The state socket has closed. The old peer's return
                    // check must still reach the listener during admission.
                    let mut check = crate::observe::dial(
                        std::net::SocketAddrV4::new(local, 4002),
                        Some(if cached { ip } else { root }),
                        Duration::from_secs(2),
                    ).unwrap();
                    check.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    write_frame(&mut check, &[1], 4002).unwrap();
                    assert_eq!(read_frame(&mut check, 100, 100).unwrap().0, [1, 0]);
                    println!("callback accepted between startup and live greeting");
                }
                let fork_height = if fault == "stale" { 12 } else { 11 };
                write_frame(&mut status, &[2, 1, fork_height, 14, 109, 50, 0], 4002).unwrap();
                if fault == "stale" {
                    return;
                }
                if discovery {
                    decline(root_stream, false, fault == "limited");
                    if fault == "limited" {
                        return;
                    }
                    if !cached {
                        refer(root_rpc, ip);
                    }
                }
                let mut socket = accept(&stream);
                if let Some(local) = bind {
                    assert_eq!(socket.peer_addr().unwrap().ip(), local);
                    let reply = crate::observe::rpc(local, Some(ip), net_utils::GossipRpcRequest::Peers).unwrap();
                    assert!(matches!(reply, net_utils::GossipRpcResponse::Peers(rows) if rows.is_empty()));
                }
                let hello: TcpGreeting =
                    read_bincode_frame(&mut socket, 1000, 1000, Some(1000)).unwrap();
                assert_eq!(
                    hello,
                    TcpGreeting {
                        send_abci: false,
                        broadcast_group: BroadcastGroup::SplitClientBlocks,
                        id: TcpId::Live
                    }
                );
                write_bincode_frame(&mut socket, AbciStreamGreeting::Kind3, 4001).unwrap();
                write_frame(&mut socket, &live, 4001).unwrap();
                let mut request = accept(&rpc);
                assert_eq!(read_frame(&mut request, 100, 100).unwrap().0, [0, 51, 51]);
                let mut parent = clients[0].clone();
                if matches!(fault, "bad-parent" | "bad-referral") {
                    parent.block.signature.limbs[0] ^= 1;
                }
                write_frame(
                    &mut request,
                    &encode_client_blocks_reply(&[&parent]).unwrap(),
                    4002,
                )
                .unwrap();
                if count.get() == 2 {
                    write_frame(&mut socket, &following, 4001).unwrap();
                }
            });
            let listeners = callbacks::Listeners::open(bind).unwrap();
            let mut search = crate::observe::discovery::Search::default();
            let published = restore_from_roots(
                config.clone(),
                &out,
                Some(&release),
                DEFAULT_EVM_BYTES,
                |peer| {
                    assert!(cached);
                    assert_eq!(peer, root);
                    search.for_state(&config, peer, bind)
                },
                |req| exchange(req, &listeners),
                |vote, evidence| {
                    vote.height == 11
                        && vote.l1_hash == linked
                        && matches!(evidence, StateQuorum::Left([]) | StateQuorum::Right([]))
                },
                |_| assert!(cached),
            )
            .unwrap();
            finish(
                published,
                &out,
                &config,
                &listeners,
                search,
                Some((ChainName::Mainnet, release.index(), count)),
                &mut output,
            )
        });
        if discovery {
            // No recursive Peers request or second lookup at the same root.
            for listener in [root_rpc, &rpc, &stream] {
                listener.set_nonblocking(true).unwrap();
                assert_eq!(listener.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
            }
        }
        let verified = out.join("verified");
        assert_eq!(fs::read(verified.join("state.rmp")).unwrap(), bytes);
        let text = String::from_utf8(output).unwrap();
        println!("synthetic admission {fault} {text}");
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(rows[0]["kind"], "startup_checkpoint");
        assert_eq!(rows[0]["abci_digest"], expected);
        if matches!(fault, "valid" | "two" | "fresh" | "cached") {
            result.unwrap();
            assert_eq!(rows.len(), count.get() as usize + 1);
            let batch = &rows[1];
            assert_eq!(batch["kind"], "verified_batch");
            assert_eq!(batch["peer"], ip.to_string());
            assert_eq!(batch["matched_checkpoint_root"], expected);
            assert_eq!(batch["first_round"], 51);
            assert_eq!(batch["last_round"], 52);
            assert_eq!(batch["last_block_digest"], last);
            assert_eq!(batch["signed_snapshot"], true);
            assert_eq!(batch["batch_verified"], true);
            assert_eq!(batch["network_root_verified"], false);
            assert_eq!(batch["executed"], false);
            if count.get() == 2 {
                let next = &rows[2];
                assert_eq!(next["checkpoint_height"], 11);
                assert_eq!(next["checkpoint_round"], 50);
                assert_eq!(next["verified_height"], 14);
                assert_eq!(next["last_round"], 53);
                assert_eq!(next["first_parent_digest"], last);
                assert_eq!(next["signed_snapshot"], true);
                assert_eq!(next["executed"], false);
            }
        } else {
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains(if fault == "stale" {
                    "stale hardfork"
                } else if fault == "limited" {
                    "no eligible peer accepted"
                } else {
                    "NV admission"
                }),
                "{error}"
            );
            assert_eq!(rows.len(), 1);
            assert_eq!(
                stream.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        fs::remove_dir_all(&out).unwrap();
    }
}
