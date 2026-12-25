#![cfg(target_os = "linux")]
//! Issue #11360 Slice 2: #115 disconnect/reconnect, rate-limiting & override
//! config enforcement, malformed-frame rejection, and multi-peer loopback
//! compatibility tests between real `hl-node` processes.
//!
//! Captured socket frames are checked against `wire.tsv` in
//! `research/work-items/RE-012-i11360-disconnect-limits-malformed-w2/`, whose
//! `verify.py` runs the pinned #115 ELF frame readers/writers and body codecs
//! (`tools/x86_115.py`) over every valid AND malformed frame. Set `HL_WIRE_OUT`
//! to write captured frames to a directory instead of comparing.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use bincode_fork::{ByteVec, encode_to_vec, standard};
use hl_node::client_block_sync::encode_client_blocks_reply;
use hl_node::loopback_sync::ClientBlocksServer;
use net_utils::gossip::BroadcastGroup::Default as Whole;
use net_utils::{
    AbciStreamGreeting, FramedTcpStream, GossipRpcRequest, GossipRpcResponse, GreetingHash,
    PeerEntry,
};
use node_runtime::gossip_rpc::wire::ReplayPayload;
use node115_client_block_success::Client;
use node115_replay_wire_encoder::encode_replay_payload;

mod node_processes;
use node_processes::{
    Dir, Node, Wire, answer_dial_back, cluster, dial, exchange, extend, frame, genesis, greeting,
    ip, read_frame,
};

fn write_override(dir: &Dir, json: &str) {
    let path = dir.0.join("override_gossip_config.json");
    let modified = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified());
    let before = modified(&path);
    std::fs::write(&path, json).unwrap();
    if let Ok(before) = before {
        // #115 compares override mtime in whole seconds (0x15027d0 / 0x57d3009).
        let later = before + Duration::from_secs(2);
        let file = std::fs::File::options().append(true).open(&path).unwrap();
        file.set_modified(later.max(modified(&path).unwrap()))
            .unwrap();
    }
}

/// Send raw bytes on a fresh loopback connection and verify the server closes
/// cleanly without sending any reply bytes.
fn send_raw_expect_close(source: u8, server: u8, port: u16, raw: &[u8]) {
    let mut stream = dial(Some(source), server, port);
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = stream.write_all(raw);
    let _ = stream.shutdown(Shutdown::Write);
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => {}
        other => panic!(
            "malformed frame to {}:{} was not closed cleanly: {other:?}",
            ip(server),
            port
        ),
    }
}

/// Accept streams on 4001 of `node`, reporting `(accepted_at, stream)`.
fn accept_4001(node: u8) -> Receiver<(Instant, TcpStream)> {
    let listener = TcpListener::bind((ip(node), 4001)).unwrap();
    let (send, rx) = channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            if send.send((Instant::now(), stream)).is_err() {
                return;
            }
        }
    });
    rx
}

/// Serve 4002 `Peers` returning `rows`.
fn serve_peers_4002(node: u8, rows: Vec<PeerEntry>) {
    let listener = TcpListener::bind((ip(node), 4002)).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let Ok(mut framed) = FramedTcpStream::new(stream, 1000, 1000) else {
                continue;
            };
            if framed.recv_limited_bincode::<GossipRpcRequest>(1000).ok()
                == Some(GossipRpcRequest::Peers)
            {
                let _ = framed.send_bincode(GossipRpcResponse::Peers(rows.clone()));
            }
        }
    });
}

fn encode_whole_block(client: &Client) -> Vec<u8> {
    let Client { block, attachments } = client.clone();
    let payload = ReplayPayload::Block {
        block: Box::new(block),
        attachments: Some(attachments),
    };
    encode_replay_payload(&payload).unwrap()
}

fn maybe_record(wire: Wire, group: &str) {
    if let Some(path) = std::env::var_os("HL_WIRE_OUT") {
        std::fs::write(Path::new(&path).join(format!("{group}.tsv")), wire.0).unwrap();
    } else {
        let expected_wire = include_str!(
            "../../../research/work-items/RE-012-i11360-disconnect-limits-malformed-w2/wire.tsv"
        );
        wire.check(expected_wire, group);
    }
}

#[test]
fn malformed_frames_rejected_on_4001_and_4002_without_leaking_slots() {
    let cluster = cluster();
    let seed = genesis("malformed-seed", &cluster);
    let (_, clients, _) = extend(
        &seed,
        &cluster,
        cluster.genesis_qc(),
        vec![vec![b"tx-malformed-control".to_vec()]],
    );
    let _node = Node::start(&seed, Some(1), &[]);

    // Trap socket on source IP 2: if 4001 calls dial_back on malformed frames,
    // this counter increments and the test fails.
    let dial_back_hits = Arc::new(AtomicUsize::new(0));
    {
        let hits = Arc::clone(&dial_back_hits);
        let trap_rpc = TcpListener::bind((ip(2), 4002)).unwrap();
        thread::spawn(move || {
            for stream in trap_rpc.incoming() {
                if stream.is_ok() {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
    }

    let mut wire = Wire::default();

    // Exact #115 frame-layer and codec-layer malformed inputs (verified against
    // interpreted #115 0x2b788e0 / 0x5ab4390 / 0x2ce1590 / 0x5aac6a0).
    let oversized_1001 = {
        let mut v = 1001u32.to_be_bytes().to_vec();
        v.push(0);
        v
    };
    let bad_lz4_size = {
        // marker=1 (LZ4), 4-byte LE uncompressed size = 1001 (> 1000 limit)
        let mut body = 1001u32.to_le_bytes().to_vec();
        body.extend_from_slice(&[0x00, 0x00]);
        let mut f = (body.len() as u32).to_be_bytes().to_vec();
        f.push(1);
        f.extend(body);
        f
    };
    let corrupt_lz4 = {
        // marker=1 (LZ4), claims 16 bytes uncompressed, invalid compressed token
        let mut body = 16u32.to_le_bytes().to_vec();
        body.extend_from_slice(&[0xff, 0xff]);
        let mut f = (body.len() as u32).to_be_bytes().to_vec();
        f.push(1);
        f.extend(body);
        f
    };
    let short_lz4_hdr = vec![0, 0, 0, 2, 1, 0x01, 0x02];
    let truncated_frame = {
        let mut f = 20u32.to_be_bytes().to_vec();
        f.push(0);
        f.extend_from_slice(&[0, 0, 0]);
        f
    };

    // 1. Malformed frames on port 4001 (Gossip greeting listener).
    let bad_4001: Vec<(&str, Vec<u8>)> = vec![
        ("oversized-1001", oversized_1001.clone()),
        ("lz4-limit-1001", bad_lz4_size.clone()),
        ("lz4-corrupt", corrupt_lz4.clone()),
        ("lz4-short-hdr", short_lz4_hdr.clone()),
        ("truncated", truncated_frame.clone()),
        ("greeting-empty", frame(&[])),
        ("greeting-abci-2", frame(&[2, 0, 0])),
        ("greeting-group-2", frame(&[0, 2, 0])),
        ("greeting-id-1", frame(&[0, 0, 1])),
    ];
    for (label, raw) in &bad_4001 {
        send_raw_expect_close(2, 1, 4001, raw);
        wire.row(&format!("malformed/4001-{label}"), 4001, "dialer", raw);
    }
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        dial_back_hits.load(Ordering::SeqCst),
        0,
        "4001 listener must reject malformed greetings before dialing peer back"
    );

    // 2. Malformed frames on port 4002 (GossipRpc listener).
    let bad_4002: Vec<(&str, Vec<u8>)> = vec![
        ("oversized-1001", oversized_1001),
        ("lz4-limit-1001", bad_lz4_size),
        ("lz4-corrupt", corrupt_lz4),
        ("lz4-short-hdr", short_lz4_hdr),
        ("truncated", truncated_frame),
        ("rpc-empty", frame(&[])),
        ("rpc-tag-3", frame(&[3])),
        ("rpc-tag-99", frame(&[99])),
        ("rpc-blocks-short", frame(&[0, 1])),
    ];
    for (label, raw) in &bad_4002 {
        send_raw_expect_close(2, 1, 4002, raw);
        wire.row(&format!("malformed/4002-{label}"), 4002, "dialer", raw);
    }

    // 3. #115 non-1 compression marker parity: 0x2b788e0 and 0x5ab4390 treat any
    // marker != 1 (e.g. 2) as raw (uncompressed). Verify both 4001 and 4002 match.
    answer_dial_back(3);
    let mut live_stream = dial(Some(3), 1, 4001);
    let non1_greeting = vec![0, 0, 0, 3, 2, 0, 0, 0];
    live_stream.write_all(&non1_greeting).unwrap();
    let reply = read_frame(&mut live_stream);
    assert_eq!(reply, frame(&[3]));
    wire.row("malformed/4001-marker2-greeting", 4001, "dialer", &non1_greeting);
    wire.row("malformed/4001-marker2-reply", 4001, "listener", &reply);

    // Same source IP 2 can still run valid 4002 Status/Peers RPCs (no leaked per-IP permits),
    // including a Status frame with marker=2 (raw in #115 0x5ab4390).
    let mut status_s = dial(Some(2), 1, 4002);
    let non1_status = vec![0, 0, 0, 1, 2, 2];
    status_s.write_all(&non1_status).unwrap();
    let status_reply = read_frame(&mut status_s);
    assert!(status_reply.len() > 5);
    wire.row("malformed/4002-marker2-status", 4002, "dialer", &non1_status);

    let peers_req = encode_to_vec(GossipRpcRequest::Peers, standard()).unwrap();
    let peers_reply = exchange(&mut dial(Some(2), 1, 4002), &peers_req)
        .expect("4002 Peers must still succeed after malformed requests");
    let expected_peers = frame(
        &encode_to_vec(
            GossipRpcResponse::Peers(vec![PeerEntry {
                ip: ip(3),
                is_validator: false,
                value: 1,
            }]),
            standard(),
        )
        .unwrap(),
    );
    assert_eq!(peers_reply, expected_peers);

    // Admitted peer 3 can fetch ClientBlocks 1..=1.
    let one_req = encode_to_vec(
        GossipRpcRequest::ClientBlocks {
            start_height: 1,
            end_height: 1,
        },
        standard(),
    )
    .unwrap();
    let mut rpc = dial(Some(3), 1, 4002);
    rpc.write_all(&frame(&one_req)).unwrap();
    let mut rpc = FramedTcpStream::new(rpc, 1 << 20, 1 << 20).unwrap();
    let expected_block = encode_client_blocks_reply(&[&clients[0]]).unwrap();
    assert_eq!(rpc.recv_bytes(None, None).unwrap(), expected_block);
    drop(live_stream);

    maybe_record(wire, "malformed");
}

#[test]
fn listener_enforces_override_gossip_config_limits_reserved_peers_and_live_reload() {
    let cluster = cluster();
    let seed = genesis("override-listener", &cluster);
    extend(
        &seed,
        &cluster,
        cluster.genesis_qc(),
        vec![vec![b"tx-override".to_vec()]],
    );
    // #115 clamps n_gossip_peers to [8, 100] (DEFAULT_GOSSIP_PEERS = 8).
    // Configure n_gossip_peers=2 (clamps to 8) and reserve ip(50) before launch.
    let initial_cfg = format!(
        r#"{{"root_node_ips":[{{"Ip":"{}"}}],"try_new_peers":false,"chain":"Testnet","reserved_peer_ips":["{}"],"n_gossip_peers":2}}"#,
        ip(41),
        ip(50),
    );
    write_override(&seed, &initial_cfg);
    let _node = Node::start(&seed, Some(40), &[]);
    (41..=53).for_each(answer_dial_back);

    let live = greeting(false, Whole);
    let mut wire = Wire::default();

    // Admit 8 ordinary peers (41..=48), confirming n_gossip_peers=2 clamped to 8.
    let mut ordinary = Vec::new();
    for peer in 41..=48 {
        let mut s = dial(Some(peer), 40, 4001);
        assert_eq!(exchange(&mut s, &live), Some(frame(&[3])), "ordinary peer {peer}");
        ordinary.push(s);
    }

    // 9th ordinary peer (49) must receive #115 [4] (MaxPeersReached).
    let reject_49 = exchange(&mut dial(Some(49), 40, 4001), &live);
    assert_eq!(reject_49, Some(frame(&[4])));
    wire.row("override/ordinary-9th-rejected", 4001, "listener", &reject_49.unwrap());

    // Reserved peer (50) bypasses ordinary capacity and gets [3] (up to 2 streams).
    let mut s50_a = dial(Some(50), 40, 4001);
    let admit_50 = exchange(&mut s50_a, &live);
    assert_eq!(admit_50, Some(frame(&[3])));
    wire.row("override/reserved-admitted", 4001, "listener", &admit_50.unwrap());
    let mut s50_b = dial(Some(50), 40, 4001);
    assert_eq!(exchange(&mut s50_b, &live), Some(frame(&[3])));
    // Third stream from the same reserved IP still hits per-IP 2-stream cap -> silent close.
    let third_50 = exchange(&mut dial(Some(50), 40, 4001), &live);
    assert_eq!(third_50, None);
    wire.row("override/reserved-3rd-stream-closed", 4001, "listener", &[]);

    // Disconnect ordinary peer 48 -> slot frees -> ordinary peer 49 is admitted.
    let s48 = ordinary.pop().unwrap();
    s48.shutdown(Shutdown::Both).unwrap();
    drop(s48);
    let deadline = Instant::now() + Duration::from_secs(15);
    let s49 = loop {
        let mut s = dial(Some(49), 40, 4001);
        if exchange(&mut s, &live) == Some(frame(&[3])) {
            break s;
        }
        assert!(Instant::now() < deadline, "slot did not free after disconnect");
        thread::sleep(Duration::from_millis(100));
    };
    ordinary.push(s49);

    // Live reload override_gossip_config.json (>5s wall-clock gate + newer whole-second mtime):
    // raise n_gossip_peers to 9 and add ip(51) to reserved_peer_ips.
    thread::sleep(Duration::from_secs(6));
    let updated_cfg = format!(
        r#"{{"root_node_ips":[{{"Ip":"{}"}}],"try_new_peers":false,"chain":"Testnet","reserved_peer_ips":["{}","{}"],"n_gossip_peers":9}}"#,
        ip(41),
        ip(50),
        ip(51),
    );
    write_override(&seed, &updated_cfg);

    // Newly reserved peer 51 and 9th ordinary peer 52 are both admitted without restart!
    let mut s51 = dial(Some(51), 40, 4001);
    let admit_51 = exchange(&mut s51, &live);
    assert_eq!(admit_51, Some(frame(&[3])));
    wire.row("override/reloaded-reserved-admitted", 4001, "listener", &admit_51.unwrap());

    let mut s52 = dial(Some(52), 40, 4001);
    let admit_52 = exchange(&mut s52, &live);
    assert_eq!(admit_52, Some(frame(&[3])));
    wire.row("override/reloaded-ordinary-9th-admitted", 4001, "listener", &admit_52.unwrap());

    // 10th ordinary peer (53) now hits the reloaded n_gossip_peers=9 limit -> [4].
    let reject_53 = exchange(&mut dial(Some(53), 40, 4001), &live);
    assert_eq!(reject_53, Some(frame(&[4])));
    wire.row("override/reloaded-ordinary-10th-rejected", 4001, "listener", &reject_53.unwrap());

    // Keep streams alive until assertions complete.
    let _ = (ordinary, s50_a, s50_b, s51, s52);
    maybe_record(wire, "override");
}

#[test]
fn dialer_handles_all_refusal_tags_malformed_stream_frames_and_multi_peer_failover() {
    // Run Topology A (refusal tags [2], [5], [0] -> [3]) and Topology B
    // (malformed stream frames + disconnect + failover to real seed -> downstream relay)
    // concurrently so total runtime stays ~20s.
    let topo_a = thread::spawn(run_refusal_tags_topology);
    let topo_b = thread::spawn(run_malformed_stream_and_multipeer_failover_topology);
    let wire_a = topo_a.join().unwrap();
    let wire_b = topo_b.join().unwrap();

    let mut combined = Wire::default();
    combined.0.push_str(&wire_a.0);
    combined.0.push_str(&wire_b.0);
    maybe_record(combined, "failover");
}

/// Topology A: verify #115 greeting refusal tags [2] (NoQuorum), [5] (RateLimited),
/// and [0] (Kind0 inconsistent greeting) are all definitive (dialed ONCE, no 2s
/// retry) and fail over across discovered validator peers to peer 64 ([3]) which
/// delivers a verified block.
fn run_refusal_tags_topology() -> Wire {
    let cluster = cluster();
    let (prod, follower_dir) = (
        genesis("refusal-prod", &cluster),
        genesis("refusal-follower", &cluster),
    );
    let (root, clients, _) = extend(
        &prod,
        &cluster,
        cluster.genesis_qc(),
        vec![vec![b"tx-after-refusals".to_vec()]],
    );

    let rx61 = accept_4001(61);
    let rx62 = accept_4001(62);
    let rx63 = accept_4001(63);
    let rx64 = accept_4001(64);
    let val = |node| PeerEntry {
        ip: ip(node),
        is_validator: true,
        value: 1,
    };
    serve_peers_4002(61, vec![val(62)]);
    serve_peers_4002(62, vec![val(63)]);
    serve_peers_4002(63, vec![val(64)]);
    let prod_engine = Arc::new(RwLock::new(prod.open()));
    let _server64 = ClientBlocksServer::bind(
        SocketAddrV4::new(ip(64), 4002),
        SocketAddrV4::new(ip(64), 3999),
        &prod_engine,
    )
    .unwrap();

    let cfg = format!(
        r#"{{"root_node_ips":[{{"Ip":"{}"}}],"try_new_peers":true,"chain":"Testnet","reserved_peer_ips":[],"split_client_blocks":false}}"#,
        ip(61)
    );
    write_override(&follower_dir, &cfg);
    let running = Node::start(&follower_dir, Some(65), &[61]);

    let mut wire = Wire::default();
    let kind0_reply = encode_to_vec(
        AbciStreamGreeting::Kind0 {
            blob: ByteVec(vec![0x11; 32]),
            height: 1,
            hash: Box::new(GreetingHash::Signatures {
                first: [0x22; 32],
                left: Vec::new(),
                right: Vec::new(),
                last: [0x22; 32],
            }),
        },
        standard(),
    )
    .unwrap();

    // 61 -> [2] (NoQuorum), 62 -> [5] (RateLimited), 63 -> [0] (Kind0 inconsistent)
    let mut times = Vec::new();
    for (name, rx, reply_body) in [
        ("refuse-2-no-quorum", &rx61, vec![2u8]),
        ("refuse-5-rate-limit", &rx62, vec![5u8]),
        ("refuse-0-kind0", &rx63, kind0_reply),
    ] {
        let (at, mut s) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(read_frame(&mut s), frame(&greeting(false, Whole)));
        let framed_reply = frame(&reply_body);
        s.write_all(&framed_reply).unwrap();
        if name != "refuse-0-kind0" {
            wire.row(&format!("failover/{name}"), 4001, "listener", &framed_reply);
        }
        times.push(at);
    }

    // 64 -> [3] (Live accepted) + streams real #115 block 1.
    let (at64, mut s64) = rx64.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(read_frame(&mut s64), frame(&greeting(false, Whole)));
    s64.write_all(&frame(&[3])).unwrap();
    let mut f64 = FramedTcpStream::new(s64, 1 << 20, 1 << 20).unwrap();
    f64.send_bytes(&encode_whole_block(&clients[0]), None, None)
        .unwrap();
    running.wait_for(&format!("synced to height=1 abci_root={root}"));
    times.push(at64);

    // Every definitive refusal waited ~5s (CandidateFailure::RETRY_DELAY) with ZERO 2s retries.
    for pair in times.windows(2) {
        let gap = (pair[1] - pair[0]).as_secs_f64();
        assert!(
            (4.5..7.5).contains(&gap),
            "expected ~5s RETRY_DELAY after definitive refusal, got {gap:.2}s"
        );
    }
    assert!(rx61.try_recv().is_err(), "61 must not be retried after [2]");
    assert!(rx62.try_recv().is_err(), "62 must not be retried after [5]");
    assert!(rx63.try_recv().is_err(), "63 must not be retried after [0]");
    wire
}

/// Topology B: middle hl-node (73) connects to peer 72 which accepts [3], sends
/// verified block 1, then injects 6 distinct malformed stream frames / abrupt
/// disconnects across consecutive reconnects (verifying ~100ms reconnect and zero
/// crashes), then refuses with [4] and advertises real seed hl-node (71).
/// Middle node 73 discovers 71, syncs blocks 1..=2, survives a restart of seed 71
/// with blocks 3..=4, and relays all blocks live to downstream hl-node 74.
fn run_malformed_stream_and_multipeer_failover_topology() -> Wire {
    let cluster = cluster();
    let (seed_dir, mid_dir, leaf_dir) = (
        genesis("mp-seed", &cluster),
        genesis("mp-mid", &cluster),
        genesis("mp-leaf", &cluster),
    );
    // Two separate commit-proof batches (1 block each) so block 1 applies immediately.
    let (root1, b1, qc1) = extend(&seed_dir, &cluster, cluster.genesis_qc(), vec![vec![b"m1".to_vec()]]);
    let (root2, _b2, qc2) = extend(&seed_dir, &cluster, qc1, vec![vec![b"m2".to_vec()]]);

    let mut seed_node = Node::start(&seed_dir, Some(71), &[]);
    let rx72 = accept_4001(72);
    serve_peers_4002(
        72,
        vec![PeerEntry {
            ip: ip(71),
            is_validator: true,
            value: 1,
        }],
    );

    let mid_cfg = format!(
        r#"{{"root_node_ips":[{{"Ip":"{}"}}],"try_new_peers":true,"chain":"Testnet","reserved_peer_ips":[],"split_client_blocks":false}}"#,
        ip(72)
    );
    write_override(&mid_dir, &mid_cfg);
    let mid_node = Node::start(&mid_dir, Some(73), &[72]);
    let leaf_node = Node::start(&leaf_dir, Some(74), &[73]);

    let mut wire = Wire::default();

    // 6 distinct malformed stream frames / abrupt disconnects on an admitted [3] live stream.
    let bad_stream_frames: Vec<(&str, Vec<u8>)> = vec![
        ("stream-truncated-block-tag0", vec![0, 0, 0, 1, 2, 0]),
        (
            "stream-corrupt-lz4",
            vec![0, 0, 0, 6, 1, 16, 0, 0, 0, 0xff, 0xff],
        ),
        ("stream-lz4-short-hdr", vec![0, 0, 0, 2, 1, 0x01, 0x02]),
        (
            "stream-oversized-10mb",
            {
                let mut v = 10_000_001u32.to_be_bytes().to_vec();
                v.push(0);
                v
            },
        ),
        ("stream-bad-tag-2", frame(&[2])),
        ("stream-truncated-eof", vec![0, 0, 0, 50, 0, 1, 2, 3]),
    ];

    let mut prev_disconnect: Option<Instant> = None;
    for (idx, (label, raw)) in bad_stream_frames.iter().enumerate() {
        let (accepted_at, mut s) = rx72.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(s.peer_addr().unwrap().ip(), IpAddr::V4(ip(73)));
        if let Some(sent_at) = prev_disconnect {
            let delay = accepted_at.saturating_duration_since(sent_at);
            assert!(
                (80..2500).contains(&delay.as_millis()),
                "reconnect after {label} took {delay:?} (expected ~100ms)"
            );
        }
        assert_eq!(read_frame(&mut s), frame(&greeting(false, Whole)));
        s.write_all(&frame(&[3])).unwrap();
        if idx == 0 {
            // Deliver valid verified block 1 before injecting the first malformed frame.
            let mut f = FramedTcpStream::new(s.try_clone().unwrap(), 1 << 20, 1 << 20).unwrap();
            f.send_bytes(&encode_whole_block(&b1[0]), None, None)
                .unwrap();
            mid_node.wait_for(&format!("synced to height=1 abci_root={root1}"));
            leaf_node.wait_for(&format!("synced to height=1 abci_root={root1}"));
        }
        let sent = Instant::now();
        let _ = s.write_all(raw);
        let _ = s.shutdown(Shutdown::Both);
        drop(s);
        prev_disconnect = Some(sent);
        wire.row(&format!("failover/{label}"), 4001, "listener", raw);
    }

    // On reconnect #7, peer 72 refuses with [4] -> 73 discovers real seed 71 via 4002 Peers
    // and opens a live stream to 71!
    let (_, mut s) = rx72.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(read_frame(&mut s), frame(&greeting(false, Whole)));
    s.write_all(&frame(&[4])).unwrap();
    drop(s);

    mid_node.wait_for(&format!("live stream from {}: open", ip(71)));
    mid_node.wait_for(&format!("synced to height=2 abci_root={root2}"));
    leaf_node.wait_for(&format!("synced to height=2 abci_root={root2}"));

    // Restart real seed 71 with blocks 3..=4 -> tests live disconnect, reconnect,
    // and multi-hop relay to downstream leaf 74!
    drop(seed_node);
    let keeper = thread::spawn(move || {
        while let Ok((_, mut s)) = rx72.recv_timeout(Duration::from_secs(20)) {
            let _ = read_frame(&mut s);
            let _ = s.write_all(&frame(&[4]));
        }
    });
    let (root4, ..) = extend(
        &seed_dir,
        &cluster,
        qc2,
        vec![vec![b"m3".to_vec()], vec![b"m4".to_vec()]],
    );
    seed_node = Node::start(&seed_dir, Some(71), &[]);
    let synced4 = format!("synced to height=4 abci_root={root4}");
    mid_node.wait_for(&synced4);
    leaf_node.wait_for(&synced4);
    assert!(mid_node.health().contains(&root4));
    assert!(leaf_node.health().contains(&root4));

    drop(seed_node);
    drop(mid_node);
    drop(leaf_node);
    let _ = keeper;
    wire
}
