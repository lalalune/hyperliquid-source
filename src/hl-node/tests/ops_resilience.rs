#![forbid(unsafe_code)]
//! End-to-end operational resilience integration tests for synchronized `hl-node` (`#11361`):
//! - HTTP connection cap saturation (`MAX_CONNECTIONS` -> `503 too many connections`), partial &
//!   full capacity recovery, and zero permit leaks across normal/malformed/oversized/EOF exits.
//! - Slowloris, partial headers, stalled body, byte trickle, idle keep-alive, and cooperative
//!   shutdown isolation without starving concurrent healthy `/health`, `/info`, and `/evm` traffic.
//! - Fail-closed recovery & rejection across corrupt `checkpoint.bin`, `evm_blocks.bin`,
//!   `ledgers.bin`, `lt_hashes.json`, `abci_state_meta.json`, and native RocksDB (`EvmState/`)
//!   files, plus atomic checkpoint preservation across write / permission failures.
//! - Sustained multi-block sync (`>100` blocks) with HyperEVM block persistence, `#115` count-based
//!   checkpoint retention pruning (`DEFAULT_RETAINED_CHECKPOINTS`), bounded disk usage, and
//!   deterministic restart convergence.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bincode_fork::{decode_from_slice, encode_to_vec, standard};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use evm::{
    EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, L1Effect, Transaction, TxKind, U256,
    keccak256,
};
use global_constants::ChainName;
use hl_node::engine::{
    BINARY_HARDFORK_VERSION, CheckpointRecord, DEFAULT_RETAINED_CHECKPOINTS, EngineError,
    NodeBlock, NodeEngine, format_hex_20, format_hex_32,
};
use hl_node::http_server::{
    HttpServerConfig, LocalHttpServer, MAX_CONNECTIONS, MAX_HTTP_BODY_BYTES, http_get, http_post,
};
use hl_node::loopback_sync::ClientBlocksServer;
use hl_node::peer_loopback::run_loopback_peer_sync;
use net_utils::tcp::admission::{
    Admission, EXEMPT_PEER, MAX_CONNECTIONS_PER_PEER, PeerCounts, PeerKey, admit_network_peer,
};
use net_utils::{
    AbciStreamGreeting, FramedTcpStream, GossipRpcRequest, GossipRpcResponse, GreetingHash,
    compress_prepend_size, decompress_size_prepended,
};
use node_runtime::gossip_rpc::GossipLimits;
use node115_db::rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use serde_json::Value;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let seq = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hl-ops-resilience-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        restore_tree_writable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn restore_tree_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(root)
        && meta.is_dir()
    {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                restore_tree_writable(&entry.path());
            }
        }
    }
}

fn start_server(engine: Arc<RwLock<NodeEngine>>) -> LocalHttpServer {
    LocalHttpServer::start(
        engine,
        HttpServerConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            serve_info: true,
            serve_evm_rpc: true,
        },
    )
    .expect("start http server")
}

fn wait_for_active(server: &LocalHttpServer, expected: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while server.active_connections() != expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        server.active_connections(),
        expected,
        "timed out waiting for active_connections == {expected}"
    );
}

fn send_raw_http(addr: SocketAddr, payload: &[u8], half_close: bool) -> (Option<u16>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect raw");
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("write timeout");
    if !payload.is_empty() {
        stream.write_all(payload).expect("write raw payload");
    }
    if half_close {
        stream.shutdown(Shutdown::Write).expect("shutdown write");
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let code = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|tok| tok.parse::<u16>().ok());
    (code, text)
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_dir() {
                    total = total.saturating_add(dir_size_bytes(&p));
                } else {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

fn numeric_checkpoint_heights(data_dir: &Path) -> Vec<u64> {
    let cp_root = data_dir.join("checkpoint");
    let mut heights: Vec<u64> = fs::read_dir(&cp_root)
        .expect("read checkpoint root")
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            name.parse::<u64>().ok()
        })
        .collect();
    heights.sort_unstable();
    heights
}

fn staging_or_replaced_entries(data_dir: &Path) -> Vec<String> {
    let cp_root = data_dir.join("checkpoint");
    let Ok(entries) = fs::read_dir(&cp_root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            (name.starts_with(".staging-") || name.starts_with(".replaced-")).then_some(name)
        })
        .collect()
}

/// Seed a rich synchronized checkpoint with blocks, spot/staking/nonce state, EVM KVS,
/// and executed HyperEVM blocks carrying logs & receipts.
fn seed_rich_checkpoint(data_dir: &Path) -> (PathBuf, [u8; 32], [u8; 20], [u8; 20], [u8; 32]) {
    let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, data_dir).expect("open");
    let alice = [0x11u8; 20];
    let emitter = [0xe2u8; 20];
    eng.register_spot_token(SpotTokenSpec {
        name: "USDC".into(),
        sz_decimals: 6,
        wei_decimals: 8,
    });
    eng.register_spot_token(SpotTokenSpec {
        name: "HYPE".into(),
        sz_decimals: 2,
        wei_decimals: 8,
    });
    eng.credit_spot_user_balance(alice, 1, 25_000_000)
        .expect("credit spot");
    eng.credit_staking_balance(alice, 500_000);
    eng.record_user_nonce(alice, 3);

    // Contract: SSTORE(slot 0, 0x42) + LOG1(topic0 = [0x77; 32], data = 0xdeadbeef)
    let mut code = vec![0x60, 0x42, 0x60, 0x00, 0x55, 0x63, 0xde, 0xad, 0xbe, 0xef, 0x60, 0x00, 0x52, 0x7f];
    code.extend_from_slice(&[0x77u8; 32]);
    code.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa1, 0x00]);
    {
        let mut evm_state = eng.evm_state_mut();
        evm_state.set_account(
            alice,
            EvmAccountRecord {
                nonce: 0,
                balance: 10u128.pow(20),
                code_hash: [0; 32],
            },
        );
        evm_state.set_contract(emitter, keccak256(&code), code);
    }

    let mut sink: Vec<L1Effect> = Vec::new();
    for h in 1u64..=3 {
        eng.apply_block(NodeBlock {
            height: h,
            round: h * 2,
            proposer_id: (h % 3) as u32,
            tx_payload: format!("rich-block-{h}").into_bytes(),
            evm_kvs_writes: vec![(format!("kv:{h}").into_bytes(), format!("val:{h}").into_bytes())],
        })
        .expect("apply block");
        let mut tx = Transaction::legacy(
            alice,
            TxKind::Call(emitter),
            h - 1,
            U256::ZERO,
            Vec::new(),
            120_000,
            U256::from_u64(100_000_000),
        );
        tx.hash = [0x50 + h as u8; 32];
        eng.build_small_evm_block_and_apply_l1_effects(
            1_700_000_000 + h,
            100_000_000,
            HyperEvmSpecId::Prague,
            ExecutorConfig::default(),
            &[tx],
            None,
            &|_, _| false,
            &mut sink,
        )
        .expect("exec evm block");
    }
    let tx_hash = eng.evm_block_at(3).expect("evm block 3").transactions[0].hash;
    let root = eng.abci_state_root();
    let cp_dir = eng.persist_checkpoint().expect("persist checkpoint");
    (cp_dir, root, alice, emitter, tx_hash)
}

#[test]
fn connection_cap_saturation_503_and_permit_recovery_across_all_exit_paths() {
    let dir = TempDir::new("conn-cap");
    let engine = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Local, dir.path()).expect("open"),
    ));
    let server = start_server(engine);
    let addr = server.local_addr();

    // 1. Saturate all MAX_CONNECTIONS (64) slots.
    let mut held: Vec<TcpStream> = (0..MAX_CONNECTIONS)
        .map(|_| TcpStream::connect(addr).expect("connect slot"))
        .collect();
    wait_for_active(&server, MAX_CONNECTIONS, Duration::from_secs(3));

    // 2. Burst of excess connections MUST return 503 promptly without wedging the accept loop.
    let t0 = Instant::now();
    for _ in 0..8 {
        let (code, body) = send_raw_http(addr, b"GET /health HTTP/1.1\r\n\r\n", false);
        assert_eq!(code, Some(503), "expected 503 at saturation, got: {body}");
        assert!(
            body.contains("too many connections"),
            "missing 503 detail: {body}"
        );
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "503 burst took too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(server.active_connections(), MAX_CONNECTIONS);

    // 3. Partial release (4 slots): concurrent healthy requests across /health, /info, /evm pass.
    held.truncate(MAX_CONNECTIONS - 4);
    wait_for_active(&server, MAX_CONNECTIONS - 4, Duration::from_secs(2));
    assert_eq!(http_get(addr, "/health").unwrap().status_code, 200);
    assert_eq!(
        http_post(addr, "/info", r#"{"type":"exchangeStatus"}"#)
            .unwrap()
            .status_code,
        200
    );
    assert_eq!(
        http_post(
            addr,
            "/evm",
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#
        )
        .unwrap()
        .status_code,
        200
    );

    // 4. Exercise error exit paths (400 malformed, 400 transfer-encoding, 400 early EOF,
    //    413 oversized body, 431 oversized header) while near capacity; no slot may leak.
    let over_body = format!(
        "POST /info HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        MAX_HTTP_BODY_BYTES + 1
    );
    let over_head = format!(
        "GET /health HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(33 * 1024)
    );
    for (payload, half_close, expected) in [
        (b"POST /info HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), false, 400),
        (b"POST /info HTTP/1.1\r\nContent-Length: nope\r\n\r\n".as_slice(), false, 400),
        (b"POST /info HTTP/1.1\r\nContent-Length: 50\r\n\r\npartial".as_slice(), true, 400),
        (over_body.as_bytes(), false, 413),
        (over_head.as_bytes(), false, 431),
    ] {
        let (code, text) = send_raw_http(addr, payload, half_close);
        assert_eq!(code, Some(expected), "unexpected status for error path: {text}");
    }

    // 5. Release remaining connections -> active_connections returns to exact 0, and a second
    //    full MAX_CONNECTIONS wave can be acquired & released cleanly.
    held.clear();
    wait_for_active(&server, 0, Duration::from_secs(2));

    let wave2: Vec<TcpStream> = (0..MAX_CONNECTIONS)
        .map(|_| TcpStream::connect(addr).expect("connect wave2"))
        .collect();
    wait_for_active(&server, MAX_CONNECTIONS, Duration::from_secs(3));
    assert_eq!(
        send_raw_http(addr, b"", false).0,
        Some(503),
        "wave 2 must hit exact cap"
    );
    drop(wave2);
    wait_for_active(&server, 0, Duration::from_secs(2));
    assert_eq!(http_get(addr, "/health").unwrap().status_code, 200);
    server.stop();
}

#[test]
fn slow_clients_keepalive_and_adversarial_framing_do_not_starve_healthy_traffic() {
    let dir = TempDir::new("slow-clients");
    let (_, _, alice, _, _) = seed_rich_checkpoint(dir.path());
    let engine = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Testnet, dir.path()).expect("restore"),
    ));
    let server = start_server(engine);
    let addr = server.local_addr();

    // 1. Idle connections (0 bytes sent).
    let idle: Vec<TcpStream> = (0..6)
        .map(|_| TcpStream::connect(addr).expect("idle connect"))
        .collect();

    // 2. Partial-header slowloris connections (never complete \r\n\r\n).
    let mut partial_headers: Vec<TcpStream> = (0..6)
        .map(|_| {
            let mut s = TcpStream::connect(addr).expect("partial header connect");
            s.write_all(b"POST /info HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n")
                .expect("write partial header");
            s
        })
        .collect();

    // 3. Stalled-body slowloris connections (headers complete, body truncated and silent).
    let mut stalled_bodies: Vec<TcpStream> = (0..6)
        .map(|_| {
            let mut s = TcpStream::connect(addr).expect("stalled body connect");
            s.write_all(
                b"POST /info HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 128\r\n\r\n{\"type\":\"exch",
            )
            .expect("write stalled body");
            s
        })
        .collect();

    wait_for_active(&server, 18, Duration::from_secs(2));

    // 4. Idle keep-alive client: sends Connection: keep-alive and does NOT close write half.
    //    Server must reply immediately with Connection: close and release the slot.
    let mut keepalive = TcpStream::connect(addr).expect("keepalive connect");
    keepalive
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let ka_body = r#"{"type":"exchangeStatus"}"#;
    let ka_req = format!(
        "POST /info HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ka_body}",
        ka_body.len()
    );
    let ka_t0 = Instant::now();
    keepalive.write_all(ka_req.as_bytes()).unwrap();
    let mut ka_resp = String::new();
    keepalive.read_to_string(&mut ka_resp).unwrap();
    assert!(
        ka_t0.elapsed() < Duration::from_secs(1),
        "keep-alive reply delayed: {:?}",
        ka_t0.elapsed()
    );
    assert!(ka_resp.starts_with("HTTP/1.1 200 OK"), "{ka_resp}");
    assert!(ka_resp.contains("Connection: close"), "{ka_resp}");
    // Socket stays open in test variable, yet server has already closed & released its slot!
    wait_for_active(&server, 18, Duration::from_secs(1));

    // 5. Concurrent healthy burst across /health, /info, /evm while 18 slow clients stall.
    let alice_hex = format_hex_20(&alice);
    let t0 = Instant::now();
    let workers: Vec<_> = (0..6)
        .map(|idx| {
            let alice_hex = alice_hex.clone();
            thread::spawn(move || {
                for _ in 0..8 {
                    let h = http_get(addr, "/health").expect("health");
                    assert_eq!(h.status_code, 200);
                    assert!(h.body.contains("\"height\":3"));

                    let info = http_post(
                        addr,
                        "/info",
                        &format!(r#"{{"type":"spotClearinghouseState","user":"{alice_hex}"}}"#),
                    )
                    .expect("info");
                    assert_eq!(info.status_code, 200);
                    assert!(info.body.contains("HYPE"), "worker {idx}: {}", info.body);

                    let evm = http_post(
                        addr,
                        "/evm",
                        r#"{"jsonrpc":"2.0","id":7,"method":"eth_blockNumber","params":[]}"#,
                    )
                    .expect("evm");
                    assert_eq!(evm.status_code, 200);
                    assert_eq!(evm.body, r#"{"jsonrpc":"2.0","id":7,"result":"0x3"}"#);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().expect("healthy worker");
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "healthy burst starved by slow clients: {:?}",
        t0.elapsed()
    );

    // 6. Cooperative shutdown MUST finish promptly (<2s) even with stalled partial clients open,
    //    sending 408 to stalled partial-request clients rather than hanging 5s.
    for s in partial_headers.iter_mut().chain(stalled_bodies.iter_mut()) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    }
    let stop_t0 = Instant::now();
    server.stop();
    assert!(
        stop_t0.elapsed() < Duration::from_secs(2),
        "server.stop() hung on slowloris clients: {:?}",
        stop_t0.elapsed()
    );
    for s in partial_headers.iter_mut().chain(stalled_bodies.iter_mut()) {
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 408"),
            "expected 408 on shutdown for stalled client, got: {resp:?}"
        );
    }
    drop((idle, keepalive));
}

#[test]
fn slow_byte_trickle_hits_request_deadline_408_and_releases_slot() {
    let dir = TempDir::new("slow-deadline");
    let engine = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Local, dir.path()).expect("open"),
    ));
    let server = start_server(engine);
    let addr = server.local_addr();

    // Trickle 1 header byte every 80ms (faster than 100ms per-read timeout) to prove the
    // overall 5s REQUEST_DEADLINE terminates slowloris drips with 408 and frees the slot.
    let trickle_reader = TcpStream::connect(addr).expect("connect trickle");
    trickle_reader
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let mut trickle_writer = trickle_reader.try_clone().expect("clone trickle");
    trickle_writer
        .set_write_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let stop_trickle = Arc::new(AtomicBool::new(false));
    let reader_stop = Arc::clone(&stop_trickle);
    let reader = thread::spawn(move || {
        let mut s = trickle_reader;
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        reader_stop.store(true, Ordering::Release);
        resp
    });
    let writer_stop = Arc::clone(&stop_trickle);
    let writer = thread::spawn(move || {
        let _ = trickle_writer.write_all(b"GET /health HTTP/1.1\r\nX-Slow: ");
        for _ in 0..80 {
            if writer_stop.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(80));
            if writer_stop.load(Ordering::Acquire) || trickle_writer.write_all(b"a").is_err() {
                break;
            }
        }
    });

    // Healthy requests stay instantaneous while the trickle client is active.
    wait_for_active(&server, 1, Duration::from_secs(2));
    let h_t0 = Instant::now();
    assert_eq!(http_get(addr, "/health").unwrap().status_code, 200);
    assert!(h_t0.elapsed() < Duration::from_secs(1));

    let resp = reader.join().expect("trickle reader");
    let _ = writer.join();
    assert!(
        resp.starts_with("HTTP/1.1 408"),
        "expected 408 after REQUEST_DEADLINE, got: {resp:?}"
    );
    wait_for_active(&server, 0, Duration::from_secs(2));
    server.stop();
}

#[test]
fn corrupt_checkpoint_evm_blocks_ledgers_and_sidecars_fail_closed_without_panicking() {
    // Prepare a clean reference checkpoint once and copy it per corruption scenario so each
    // mutation starts from identical valid state.
    let template = TempDir::new("corrupt-template");
    let (template_cp, expected_root, _, _, _) = seed_rich_checkpoint(template.path());
    let cp_bin_orig = fs::read(template_cp.join("checkpoint.bin")).unwrap();
    let cp_raw_orig = decompress_size_prepended(&cp_bin_orig, 16 * 1024 * 1024).unwrap();
    let evm_blocks_orig = fs::read(template_cp.join("evm_blocks.bin")).unwrap();
    let ledgers_orig = fs::read(template_cp.join("ledgers.bin")).unwrap();
    let lt_hashes_orig = fs::read_to_string(template_cp.join("lt_hashes.json")).unwrap();
    let meta_orig = fs::read_to_string(template_cp.join("abci_state_meta.json")).unwrap();
    assert!(!evm_blocks_orig.is_empty());
    assert!(!ledgers_orig.is_empty());

    let clone_fixture = |label: &str| -> (TempDir, PathBuf) {
        let dir = TempDir::new(label);
        let dst = dir.path().join("checkpoint/3");
        fs::create_dir_all(&dst).unwrap();
        for file in [
            "checkpoint.bin",
            "evm_blocks.bin",
            "ledgers.bin",
            "lt_hashes.json",
            "abci_state_meta.json",
            "CHECKPOINT_COMPLETE",
        ] {
            fs::copy(template_cp.join(file), dst.join(file)).unwrap();
        }
        (dir, dst)
    };

    // Baseline sanity: cloned fixture restores with exact expected root.
    {
        let (dir, _) = clone_fixture("corrupt-baseline");
        let eng = NodeEngine::open_or_restore(ChainName::Testnet, dir.path()).expect("baseline");
        assert_eq!(eng.latest_height(), 3);
        assert_eq!(eng.abci_state_root(), expected_root);
        assert_eq!(eng.evm_blocks().len(), 3);
    }

    // 1. Empty, truncated, and flipped-compressed checkpoint.bin -> Codec error.
    for (name, bytes) in [
        ("cp-empty", Vec::new()),
        ("cp-short-lz4", vec![0x10, 0x00]),
        ("cp-trunc-half", cp_bin_orig[..cp_bin_orig.len() / 2].to_vec()),
    ] {
        let (dir, cp) = clone_fixture(name);
        fs::write(cp.join("checkpoint.bin"), bytes).unwrap();
        let err = NodeEngine::open_or_restore(ChainName::Testnet, dir.path())
            .err()
            .unwrap_or_else(|| panic!("{name} must fail"));
        assert!(matches!(err, EngineError::Codec(_)), "{name}: {err}");
    }

    // 2. Valid LZ4 wrapping corrupted CheckpointRecord payloads:
    //    - flipped magic bytes
    //    - truncated bincode payload
    //    - trailing garbage bytes after valid record
    {
        let mut bad_magic = cp_raw_orig.clone();
        bad_magic[7] ^= 0xff;
        let (dir, cp) = clone_fixture("cp-magic");
        fs::write(cp.join("checkpoint.bin"), compress_prepend_size(&bad_magic).unwrap()).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::Codec(_))
        ));

        let trunc_raw = &cp_raw_orig[..cp_raw_orig.len() - 5];
        let (dir, cp) = clone_fixture("cp-bincode-trunc");
        fs::write(cp.join("checkpoint.bin"), compress_prepend_size(trunc_raw).unwrap()).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::Codec(_))
        ));

        let mut trailing = cp_raw_orig.clone();
        trailing.extend_from_slice(b"junk");
        let (dir, cp) = clone_fixture("cp-trailing");
        fs::write(cp.join("checkpoint.bin"), compress_prepend_size(&trailing).unwrap()).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::Codec(_))
        ));
    }

    // 3. Valid LZ4 + valid bincode, but semantically tampered fields inside CheckpointRecord:
    //    flipped abci_state_root, flipped evm_kvs_digest, duplicate evm_kvs keys, wrong chain,
    //    wrong height.
    let (base_rec, consumed): (CheckpointRecord, usize) =
        decode_from_slice(&cp_raw_orig, standard()).unwrap();
    assert_eq!(consumed, cp_raw_orig.len());

    let write_rec = |cp: &Path, rec: &CheckpointRecord| {
        let raw = encode_to_vec(rec, standard()).unwrap();
        fs::write(cp.join("checkpoint.bin"), compress_prepend_size(&raw).unwrap()).unwrap();
    };

    {
        let (dir, cp) = clone_fixture("cp-bad-root");
        let mut rec = base_rec.clone();
        rec.abci_state_root[0] ^= 0x01;
        write_rec(&cp, &rec);
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::StateRootMismatch { .. })
        ));

        let (dir, cp) = clone_fixture("cp-bad-evmkv-digest");
        let mut rec = base_rec.clone();
        rec.evm_kvs_digest[0] ^= 0x01;
        write_rec(&cp, &rec);
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::CheckpointLoad(_))
        ));

        let (dir, cp) = clone_fixture("cp-dup-evmkv");
        let mut rec = base_rec.clone();
        let dup = rec.evm_kvs[0].clone();
        rec.evm_kvs.push(dup);
        write_rec(&cp, &rec);
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::CheckpointLoad(_))
        ));

        let (dir, cp) = clone_fixture("cp-bad-chain");
        let mut rec = base_rec.clone();
        rec.chain_id = 3; // Mainnet vs Testnet
        write_rec(&cp, &rec);
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::ChainMismatch { .. })
        ));

        let (dir, cp) = clone_fixture("cp-bad-height");
        let mut rec = base_rec.clone();
        rec.height = 99;
        write_rec(&cp, &rec);
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::CheckpointLoad(_))
        ));
    }

    // 4. Corrupt evm_blocks.bin: truncated, trailing garbage, flipped byte, giant length prefix,
    //    empty file, and deleted file.
    {
        let mut trailing_evm = evm_blocks_orig.clone();
        trailing_evm.push(0x42);
        let mut flipped_evm = evm_blocks_orig.clone();
        let mid = flipped_evm.len() / 2;
        flipped_evm[mid] ^= 0xff;
        let giant_varint = vec![254, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];

        for (name, bytes) in [
            ("evmb-trunc", evm_blocks_orig[..evm_blocks_orig.len() / 2].to_vec()),
            ("evmb-trailing", trailing_evm),
            ("evmb-flipped", flipped_evm),
            ("evmb-giant-len", giant_varint),
            ("evmb-empty", Vec::new()),
        ] {
            let (dir, cp) = clone_fixture(name);
            fs::write(cp.join("evm_blocks.bin"), bytes).unwrap();
            let res = NodeEngine::open_or_restore(ChainName::Testnet, dir.path());
            assert!(
                matches!(
                    res,
                    Err(EngineError::CheckpointLoad(_) | EngineError::StateRootMismatch { .. })
                ),
                "{name} must fail closed, got: {:?}",
                res.err()
            );
        }

        let (dir, cp) = clone_fixture("evmb-deleted");
        fs::remove_file(cp.join("evm_blocks.bin")).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::StateRootMismatch { .. })
        ));
    }

    // 5. Corrupt ledgers.bin, lt_hashes.json, and abci_state_meta.json.
    {
        let (dir, cp) = clone_fixture("ledgers-trunc");
        fs::write(cp.join("ledgers.bin"), &ledgers_orig[..ledgers_orig.len() / 2]).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::CheckpointLoad(_))
        ));

        let (dir, cp) = clone_fixture("ledgers-deleted");
        fs::remove_file(cp.join("ledgers.bin")).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::StateRootMismatch { .. })
        ));

        let (dir, cp) = clone_fixture("lt-bad-evmkv-digest");
        let mut lt: Value = serde_json::from_str(&lt_hashes_orig).unwrap();
        lt["evm_kvs_digest"] = Value::String(format_hex_32(&[0xff; 32]));
        fs::write(cp.join("lt_hashes.json"), serde_json::to_vec(&lt).unwrap()).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::LtHashesMismatch { .. })
        ));

        let (dir, cp) = clone_fixture("meta-corrupt-json");
        fs::write(cp.join("abci_state_meta.json"), &meta_orig[..meta_orig.len() / 2]).unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::CheckpointLoad(_))
        ));

        let (dir, cp) = clone_fixture("meta-future-hf");
        fs::write(
            cp.join("abci_state_meta.json"),
            format!("{{\"hardfork_version\":{}}}", BINARY_HARDFORK_VERSION + 1),
        )
        .unwrap();
        assert!(matches!(
            NodeEngine::open_or_restore(ChainName::Testnet, dir.path()),
            Err(EngineError::StateHardforkNewer(_))
        ));
    }
}

#[test]
fn corrupt_native_rocksdb_fails_closed_and_stale_kvs_repair_cleanly() {
    // 1. Corrupt EvmState/CURRENT fails closed without panicking.
    {
        let dir = TempDir::new("rocks-current");
        let (_, _, _, _, _) = seed_rich_checkpoint(dir.path());
        fs::write(dir.path().join("EvmState/CURRENT"), b"MANIFEST-999999\n").unwrap();
        let err = NodeEngine::open_or_restore(ChainName::Testnet, dir.path())
            .err()
            .expect("corrupt CURRENT must fail");
        assert!(matches!(err, EngineError::Io(_)), "got {err}");
    }

    // 2. Corrupt EvmState/MANIFEST-* fails closed without panicking.
    {
        let dir = TempDir::new("rocks-manifest");
        let (_, _, _, _, _) = seed_rich_checkpoint(dir.path());
        let manifest = fs::read_dir(dir.path().join("EvmState"))
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("MANIFEST-"))
            .expect("MANIFEST file")
            .path();
        fs::write(&manifest, b"not-a-valid-rocksdb-manifest").unwrap();
        let err = NodeEngine::open_or_restore(ChainName::Testnet, dir.path())
            .err()
            .expect("corrupt MANIFEST must fail");
        assert!(matches!(err, EngineError::Io(_)), "got {err}");
    }

    // 3. EvmState path replaced by a regular file fails closed without panicking.
    {
        let dir = TempDir::new("rocks-file");
        let (_, _, _, _, _) = seed_rich_checkpoint(dir.path());
        fs::remove_dir_all(dir.path().join("EvmState")).unwrap();
        fs::write(dir.path().join("EvmState"), b"regular-file-blocking-db").unwrap();
        let err = NodeEngine::open_or_restore(ChainName::Testnet, dir.path())
            .err()
            .expect("file at EvmState must fail");
        assert!(matches!(err, EngineError::Io(_)), "got {err}");
    }

    // 4. Concurrent DB lock contention fails closed while leaving the first engine intact.
    {
        let dir = TempDir::new("rocks-lock");
        let (_, expected_root, _, _, _) = seed_rich_checkpoint(dir.path());
        let live = NodeEngine::open_or_restore(ChainName::Testnet, dir.path()).expect("live open");
        let second = NodeEngine::open_or_restore(ChainName::Testnet, dir.path());
        assert!(matches!(second, Err(EngineError::Io(_))));
        assert_eq!(live.abci_state_root(), expected_root);
        drop(live);
        // After live closes, next open succeeds cleanly.
        let reopened = NodeEngine::open_or_restore(ChainName::Testnet, dir.path()).expect("reopen");
        assert_eq!(reopened.abci_state_root(), expected_root);
    }

    // 5. Rogue post-checkpoint mutations in native RocksDB repair back to verified checkpoint.
    {
        let dir = TempDir::new("rocks-repair");
        let (_, expected_root, _, _, _) = seed_rich_checkpoint(dir.path());
        {
            let mut raw = NativeShardKvStore::open(dir.path(), RocksDbShard::EvmState).unwrap();
            raw.write_batch(&[
                DbWriteBatchOp::Put {
                    cf: "default".into(),
                    key: b"kv:3".to_vec(),
                    value: b"tampered".to_vec(),
                },
                DbWriteBatchOp::Put {
                    cf: "default".into(),
                    key: b"rogue:key".to_vec(),
                    value: b"junk".to_vec(),
                },
            ])
            .unwrap();
        }
        let repaired = NodeEngine::open_or_restore(ChainName::Testnet, dir.path()).expect("repair");
        assert_eq!(repaired.abci_state_root(), expected_root);
        assert_eq!(repaired.persistent_evm_storage_get(b"kv:3"), Some(b"val:3".as_slice()));
        assert_eq!(repaired.persistent_evm_storage_get(b"rogue:key"), None);
    }
}

#[test]
fn write_errors_and_interrupted_staging_preserve_prior_valid_checkpoint() {
    let dir = TempDir::new("atomic-write-err");
    let (cp3, root3, _, _, _) = seed_rich_checkpoint(dir.path());
    assert!(cp3.join("CHECKPOINT_COMPLETE").is_file());

    // 1. Read-only checkpoint directory refuses new checkpoint cleanly and preserves height 3.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cp_root = dir.path().join("checkpoint");
        let mut eng = NodeEngine::open_or_restore(ChainName::Testnet, dir.path()).expect("reopen");
        eng.apply_block(NodeBlock {
            height: 4,
            round: 8,
            proposer_id: 1,
            tx_payload: b"block-4-unwritable".to_vec(),
            evm_kvs_writes: vec![(b"kv:4".to_vec(), b"val:4".to_vec())],
        })
        .expect("apply block 4");

        fs::set_permissions(&cp_root, fs::Permissions::from_mode(0o555)).unwrap();
        // Independently probe OS read-only enforcement (root ignores 0o555) BEFORE
        // calling persist_checkpoint so a regression in persist_checkpoint cannot be skipped.
        let probe_path = cp_root.join(".perm-probe");
        let dir_enforces_readonly = match fs::File::create(&probe_path) {
            Ok(_) => {
                let _ = fs::remove_file(&probe_path);
                false
            }
            Err(_) => true,
        };
        let write_attempt = dir_enforces_readonly.then(|| eng.persist_checkpoint());
        fs::set_permissions(&cp_root, fs::Permissions::from_mode(0o755)).unwrap();
        drop(eng);

        if let Some(write_attempt) = write_attempt {
            assert!(
                matches!(write_attempt, Err(EngineError::Io(_))),
                "expected IO error on read-only dir, got: {:?}",
                write_attempt
            );
            assert!(
                staging_or_replaced_entries(dir.path()).is_empty(),
                "failed write left staging/replaced dirs behind"
            );
            assert!(!cp_root.join("4").exists());
            let reopened = NodeEngine::open_or_restore(ChainName::Testnet, dir.path()).expect("restore 3");
            assert_eq!(reopened.latest_height(), 3);
            assert_eq!(reopened.abci_state_root(), root3);
            assert_eq!(reopened.evm_kv_get(b"kv:4"), None);
        }
    }

    // 2. Simulated crash artifacts (.staging-4 partial write + .replaced-3 rollback) recover cleanly.
    {
        let dir2 = TempDir::new("crash-recovery");
        let (cp3, root3, _, _, _) = seed_rich_checkpoint(dir2.path());
        let cp_root = dir2.path().join("checkpoint");
        // Simulate crash after moving height 3 -> .replaced-3 while .staging-3 was half-written.
        fs::rename(&cp3, cp_root.join(".replaced-3")).unwrap();
        fs::create_dir_all(cp_root.join(".staging-3")).unwrap();
        fs::write(cp_root.join(".staging-3/checkpoint.bin"), b"half-written").unwrap();
        fs::create_dir_all(cp_root.join(".staging-4")).unwrap();
        fs::write(cp_root.join(".staging-4/checkpoint.bin"), b"orphan").unwrap();

        let recovered = NodeEngine::open_or_restore(ChainName::Testnet, dir2.path())
            .expect("recover from interrupted publish");
        assert_eq!(recovered.latest_height(), 3);
        assert_eq!(recovered.abci_state_root(), root3);
        assert!(staging_or_replaced_entries(dir2.path()).is_empty());
        assert_eq!(numeric_checkpoint_heights(dir2.path()), vec![3]);
    }
}

#[test]
fn sustained_multi_block_sync_checkpoint_pruning_evm_blocks_and_restart_convergence() {
    let seed_dir = TempDir::new("sustained-seed");
    let follower_dir = TempDir::new("sustained-follower");

    let alice = [0xa1u8; 20];
    let bob = [0xb2u8; 20];
    let emitter = [0xe3u8; 20];
    // Contract: SSTORE(0, CALLVALUE) + LOG1(topic0=[0x99;32], data=0x01020304)
    let mut emitter_code = vec![0x34, 0x60, 0x00, 0x55, 0x63, 0x01, 0x02, 0x03, 0x04, 0x60, 0x00, 0x52, 0x7f];
    emitter_code.extend_from_slice(&[0x99u8; 32]);
    emitter_code.extend_from_slice(&[0x60, 0x04, 0x60, 0x1c, 0xa1, 0x00]);

    let (seed_root, last_evm_tx_hash, bounded_cp_bytes) = {
        let mut seed = NodeEngine::open_or_restore(ChainName::Mainnet, seed_dir.path()).expect("seed");
        {
            let mut st = seed.evm_state_mut();
            st.set_account(
                alice,
                EvmAccountRecord {
                    nonce: 0,
                    balance: 10u128.pow(21),
                    code_hash: [0; 32],
                },
            );
            st.set_contract(emitter, keccak256(&emitter_code), emitter_code.clone());
        }

        // Refuse zero retention count fail-closed.
        assert!(matches!(
            seed.persist_checkpoint_retaining(0),
            Err(EngineError::CheckpointLoad(_))
        ));
        assert!(matches!(
            seed.prune_checkpoints(0),
            Err(EngineError::CheckpointLoad(_))
        ));

        let mut sink: Vec<L1Effect> = Vec::new();
        let mut nonce = 0u64;
        let mut checkpoint_sizes = Vec::new();

        // Sustained 120-block run (> MAX_CLIENT_BLOCK_ROUNDS = 100) with periodic checkpointing
        // retaining at most 4 checkpoints + periodic executed HyperEVM blocks (small & big).
        const TOTAL_BLOCKS: u64 = 120;
        const KEEP_CHECKPOINTS: usize = 4;
        for h in 1..=TOTAL_BLOCKS {
            // Bounded rolling KV keyspace (16 slots overwritten) + per-height block digest.
            let slot_key = format!("rolling:{}", h % 16).into_bytes();
            let slot_val = h.to_le_bytes().to_vec();
            seed.apply_block(NodeBlock {
                height: h,
                round: h * 2,
                proposer_id: (h % 4) as u32,
                tx_payload: format!("sustained-blk-{h}").into_bytes(),
                evm_kvs_writes: vec![(slot_key, slot_val)],
            })
            .expect("apply sustained block");

            if h % 10 == 0 {
                let tx = Transaction::legacy(
                    alice,
                    TxKind::Call(if h % 20 == 0 { emitter } else { bob }),
                    nonce,
                    U256::from_u64(h * 100),
                    Vec::new(),
                    120_000,
                    U256::from_u64(100_000_000),
                );
                nonce += 1;
                if h % 20 == 0 {
                    seed.build_big_evm_block_and_apply_l1_effects(
                        1_700_000_000 + h,
                        100_000_000,
                        HyperEvmSpecId::Prague,
                        ExecutorConfig::default(),
                        &[tx],
                        None,
                        &|_, _| false,
                        &mut sink,
                    )
                    .expect("big evm block");
                } else {
                    seed.build_small_evm_block_and_apply_l1_effects(
                        1_700_000_000 + h,
                        100_000_000,
                        HyperEvmSpecId::Prague,
                        ExecutorConfig::default(),
                        &[tx],
                        None,
                        &|_, _| false,
                        &mut sink,
                    )
                    .expect("small evm block");
                }

                seed.persist_checkpoint_retaining(KEEP_CHECKPOINTS)
                    .expect("periodic checkpoint");
                let retained = numeric_checkpoint_heights(seed_dir.path());
                assert!(
                    retained.len() <= KEEP_CHECKPOINTS,
                    "checkpoint count exceeded retention cap at height {h}: {retained:?}"
                );
                assert_eq!(retained.last(), Some(&h));
                assert!(staging_or_replaced_entries(seed_dir.path()).is_empty());
                checkpoint_sizes.push(dir_size_bytes(&seed_dir.path().join("checkpoint")));
            }
        }

        // Exact newest 4 checkpoints retained: 90, 100, 110, 120.
        assert_eq!(
            numeric_checkpoint_heights(seed_dir.path()),
            vec![90, 100, 110, 120]
        );
        // Disk footprint stays bounded once the 4-checkpoint retention window is full,
        // and total node data_dir (including native RocksDB EvmState/) remains bounded.
        assert_eq!(checkpoint_sizes.len(), (TOTAL_BLOCKS / 10) as usize);
        let window_full_bytes = checkpoint_sizes[KEEP_CHECKPOINTS - 1];
        let final_cp_bytes = *checkpoint_sizes.last().unwrap();
        assert!(window_full_bytes > 0);
        assert!(
            final_cp_bytes < window_full_bytes * 5,
            "checkpoint dir grew unboundedly across retention window: full={window_full_bytes}, final={final_cp_bytes}"
        );
        assert!(
            final_cp_bytes < 2 * 1024 * 1024,
            "checkpoint dir unexpectedly large: {final_cp_bytes} bytes"
        );
        let total_data_dir_bytes = dir_size_bytes(seed_dir.path());
        assert!(
            total_data_dir_bytes < 16 * 1024 * 1024,
            "total data_dir (checkpoints + RocksDB EvmState) unexpectedly large: {total_data_dir_bytes} bytes"
        );
        // Rolling KV slots stay bounded: 120 blk:<h> keys + 16 rolling keys = 136 exact keys.
        assert_eq!(seed.evm_kv_count(), 136);
        assert_eq!(seed.evm_blocks().len(), 12);

        // Every tenth L1 block has an EVM block: 12 of them, numbered 1 to 12.
        let last_tx_hash = seed.evm_block_at(12).expect("evm block 12").transactions[0].hash;
        (seed.abci_state_root(), last_tx_hash, final_cp_bytes)
    };

    // Restart seed from disk and verify exact state + live /health & /evm RPC queries.
    let restored_seed = NodeEngine::open_or_restore(ChainName::Mainnet, seed_dir.path())
        .expect("restore sustained seed");
    assert_eq!(restored_seed.restored_from_checkpoint(), Some(120));
    assert_eq!(restored_seed.latest_height(), 120);
    assert_eq!(restored_seed.abci_state_root(), seed_root);
    assert_eq!(restored_seed.evm_blocks().len(), 12);
    assert_eq!(restored_seed.evm_kv_count(), 136);
    assert!(bounded_cp_bytes > 0);

    // Sync a fresh follower over multi-range loopback TCP (`1..=100`, `101..=120`) from a clean
    // block-only seed and verify exact height/root convergence + persistence across restart.
    let sync_seed_dir = TempDir::new("sustained-sync-seed");
    let mut sync_seed = NodeEngine::open_or_restore(ChainName::Mainnet, sync_seed_dir.path()).unwrap();
    for h in 1..=120u64 {
        sync_seed
            .apply_block(NodeBlock {
                height: h,
                round: h * 2,
                proposer_id: (h % 4) as u32,
                tx_payload: format!("sync-blk-{h}").into_bytes(),
                evm_kvs_writes: vec![(format!("rolling:{}", h % 16).into_bytes(), h.to_le_bytes().to_vec())],
            })
            .unwrap();
    }
    let mut follower =
        NodeEngine::open_or_restore(ChainName::Mainnet, follower_dir.path()).expect("follower");
    let report = run_loopback_peer_sync(&sync_seed, &mut follower).expect("loopback sync");
    assert_eq!(report.blocks_synced, 120);
    assert_eq!(report.follower_height, 120);
    assert_eq!(report.follower_abci_root, sync_seed.abci_state_root());
    follower.persist_checkpoint().expect("persist follower");
    drop(follower);
    let restarted_follower =
        NodeEngine::open_or_restore(ChainName::Mainnet, follower_dir.path()).expect("restart follower");
    assert_eq!(restarted_follower.latest_height(), 120);
    assert_eq!(restarted_follower.abci_state_root(), sync_seed.abci_state_root());
    assert_eq!(restarted_follower.evm_kv_count(), 136);

    // Serve restarted EVM-rich seed over HTTP and verify live RPC receipts, logs, and storage.
    let shared = Arc::new(RwLock::new(restored_seed));
    let server = start_server(Arc::clone(&shared));
    let addr = server.local_addr();
    let health = http_get(addr, "/health").expect("health");
    assert_eq!(health.status_code, 200);
    assert!(health.body.contains("\"height\":120"));
    assert!(health.body.contains(&format_hex_32(&seed_root)));

    let receipt = http_post(
        addr,
        "/evm",
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["{}"]}}"#,
            format_hex_32(&last_evm_tx_hash)
        ),
    )
    .expect("receipt");
    assert_eq!(receipt.status_code, 200);
    assert!(receipt.body.contains("\"status\":\"0x1\""), "{}", receipt.body);
    assert!(receipt.body.contains("\"blockNumber\":\"0xc\""), "{}", receipt.body);

    let storage = http_post(
        addr,
        "/evm",
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getStorageAt","params":["{}","0x0","latest"]}}"#,
            format_hex_20(&emitter)
        ),
    )
    .expect("storage");
    assert_eq!(storage.status_code, 200);
    // Final big block at height 120 sent value = 120 * 100 = 12_000 = 0x2ee0 into slot 0.
    assert!(storage.body.contains("00002ee0\""), "{}", storage.body);

    let b12_hash = format_hex_32(
        &shared
            .read()
            .unwrap()
            .evm_block_at(12)
            .expect("evm block 12")
            .hash,
    );
    let logs = http_post(
        addr,
        "/evm",
        &format!(r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getLogs","params":[{{"blockHash":"{b12_hash}"}}]}}"#),
    )
    .expect("logs");
    assert_eq!(logs.status_code, 200);
    let logs_val: Value = serde_json::from_str(&logs.body).expect("logs json");
    let log_rows = logs_val["result"]
        .as_array()
        .unwrap_or_else(|| panic!("expected logs array, got: {}", logs.body));
    assert_eq!(log_rows.len(), 1);
    assert_eq!(log_rows[0]["data"], "0x01020304");
    server.stop();
}

#[test]
fn node115_peer_connection_limits_and_client_blocks_server_recover_cleanly() {
    // 1. Node #115 consensus network admission (0x29f7280 / 0x2af96d5):
    //    MAX_CONNECTIONS_PER_PEER == 2 for non-loopback peers, 127.0.0.1 exempt,
    //    and release restores capacity cleanly.
    assert_eq!(MAX_CONNECTIONS_PER_PEER, 2);
    let counts = PeerCounts::new();
    let peer_ip = Ipv4Addr::new(198, 51, 100, 42);
    let peer_addr = SocketAddr::from((peer_ip, 50000));
    assert_eq!(
        admit_network_peer(&counts, peer_addr, 4003, |ip| ip == peer_ip),
        Admission::Admitted
    );
    assert_eq!(
        admit_network_peer(&counts, peer_addr, 4003, |ip| ip == peer_ip),
        Admission::Admitted
    );
    assert_eq!(
        admit_network_peer(&counts, peer_addr, 4003, |ip| ip == peer_ip),
        Admission::ClosedOverLimit
    );
    counts.release(PeerKey {
        ip: peer_ip.into(),
        listener_port: 4003,
    });
    assert_eq!(
        admit_network_peer(&counts, peer_addr, 4003, |ip| ip == peer_ip),
        Admission::Admitted
    );
    // Exact 127.0.0.1 exempt from per-peer cap (#115 0x29f7434).
    let local_addr = SocketAddr::from((EXEMPT_PEER, 50001));
    for _ in 0..4 {
        assert_eq!(
            admit_network_peer(&counts, local_addr, 4003, |_| false),
            Admission::Admitted
        );
    }

    // 2. Node #115 GossipLimits (0x5a5e384): 2 permits per IP, 16 global across ordinary peers,
    //    released deterministically on drop.
    let limits = GossipLimits::default();
    let mut held = Vec::new();
    for host in 1u8..=8 {
        let ip = Ipv4Addr::new(198, 51, 100, host);
        held.push(limits.admit_connection(ip).expect("permit 1"));
        held.push(limits.admit_connection(ip).expect("permit 2"));
        assert!(
            limits.admit_connection(ip).is_err(),
            "3rd concurrent connection from same IP must fail"
        );
    }
    // Global pool (16) is now saturated -> distinct 9th IP is also refused.
    let ninth = Ipv4Addr::new(198, 51, 100, 9);
    assert!(limits.admit_connection(ninth).is_err());
    // Dropping one permit restores capacity immediately.
    held.pop();
    let recovered = limits
        .admit_connection(ninth)
        .expect("capacity must return after permit drop");
    drop(recovered);
    drop(held);

    // 3. Live ClientBlocksServer on ephemeral loopback ports enforces per-IP GossipLimits (2)
    //    and recovers immediately once stalled peers disconnect.
    let dir = TempDir::new("client-blocks-cap");
    let eng = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Local, dir.path()).expect("open"),
    ));
    let server = ClientBlocksServer::bind(
        std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &eng,
    )
    .expect("bind client blocks server");
    let peer = server.peer();

    let s1 = TcpStream::connect(peer.gossip_rpc).expect("gossip conn 1");
    let s2 = TcpStream::connect(peer.gossip_rpc).expect("gossip conn 2");
    // Poll until both per-IP permits are held and a 3rd simultaneous loopback gossip
    // connection exceeds the per-IP limit (2) and is closed.
    let refuse_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut s3 = TcpStream::connect(peer.gossip_rpc).expect("gossip conn 3");
        s3.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut buf = [0u8; 1];
        match s3.read(&mut buf) {
            Ok(0) => break,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                assert!(
                    Instant::now() < refuse_deadline,
                    "3rd gossip connection was not refused within 2s"
                );
                thread::sleep(Duration::from_millis(10));
            }
            other => panic!("expected 3rd gossip connection to be refused, got {other:?}"),
        }
    }
    drop((s1, s2));

    // After release, retry GossipRpc Status with bounded backoff until workers observe FIN
    // and return their per-IP permits, then verify AbciStream greeting succeeds cleanly.
    let recover_deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        let attempt = TcpStream::connect(peer.gossip_rpc).and_then(|rpc_stream| {
            rpc_stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut framed_rpc = FramedTcpStream::new(rpc_stream, 4096, 4096)?;
            framed_rpc
                .send_bincode(GossipRpcRequest::Status)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            framed_rpc
                .recv_limited_bincode::<GossipRpcResponse>(4096)
                .map_err(|e| std::io::Error::other(e.to_string()))
        });
        match attempt {
            Ok(reply) => break reply,
            Err(_) if Instant::now() < recover_deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("gossip capacity did not recover within 2s: {err}"),
        }
    };
    assert!(matches!(status, GossipRpcResponse::GossipStatus(Some(_))));

    let abci_stream = TcpStream::connect(peer.abci_stream).expect("abci connect");
    abci_stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut framed_abci = FramedTcpStream::new(abci_stream, 4096, 4096).unwrap();
    let root = eng.read().unwrap().abci_state_root();
    framed_abci
        .send_bincode(AbciStreamGreeting::Kind0 {
            blob: bincode_fork::ByteVec(root.to_vec()),
            height: 0,
            hash: Box::new(GreetingHash::Signatures {
                first: root,
                left: Vec::new(),
                right: Vec::new(),
                last: root,
            }),
        })
        .unwrap();
    let greeting: AbciStreamGreeting = framed_abci.recv_limited_bincode(4096).unwrap();
    assert!(matches!(greeting, AbciStreamGreeting::Kind0 { height: 0, .. }));
    drop(server);
}

#[test]
fn default_persist_checkpoint_enforces_node115_count_retention_cap() {
    let dir = TempDir::new("default-retention");
    let mut eng = NodeEngine::open_or_restore(ChainName::Local, dir.path()).expect("open");
    let total = DEFAULT_RETAINED_CHECKPOINTS as u64 + 5;
    for h in 1..=total {
        eng.apply_block(NodeBlock {
            height: h,
            round: h,
            proposer_id: 0,
            tx_payload: Vec::new(),
            evm_kvs_writes: vec![(b"tip".to_vec(), h.to_le_bytes().to_vec())],
        })
        .expect("apply");
        eng.persist_checkpoint().expect("persist default");
    }
    let expected_root = eng.abci_state_root();
    drop(eng);

    let retained = numeric_checkpoint_heights(dir.path());
    assert_eq!(retained.len(), DEFAULT_RETAINED_CHECKPOINTS);
    assert_eq!(retained.first(), Some(&6));
    assert_eq!(retained.last(), Some(&total));
    assert!(staging_or_replaced_entries(dir.path()).is_empty());

    let restored = NodeEngine::open_or_restore(ChainName::Local, dir.path()).expect("restore");
    assert_eq!(restored.latest_height(), total);
    assert_eq!(restored.abci_state_root(), expected_root);
}
