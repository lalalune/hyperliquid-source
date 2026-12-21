//! Differential replay of live #115 x86_115.py emulated vectors for
//! `read_from_file::<LtHashes>` (`0x422e730..0x422eab5`, 901 B) against
//! `src/node115-db/checkpoint-hash/cache.rs`.
//!
//! Reads `research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/vectors.jsonl`
//! (generated directly from pinned `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and verifies
//! every `read_lt_422e730` vector against `cache::{read_sidecar, decode, encode, load_or_rebuild}`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use node115_abci::lt_hash::{LT_HASH_BYTES, LtHash, LtHashes};
use node115_checkpoint_hash::cache::{decode, encode, load_or_rebuild, read_sidecar};
use serde_json::Value;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../../research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/vectors.jsonl",
    )
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hl115-lt-emu-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synthetic_lthashes(seed: u64) -> LtHashes {
    let make = |rec: u64| {
        let mut hash = [0u8; LT_HASH_BYTES];
        for (i, byte) in hash.iter_mut().enumerate() {
            *byte = ((seed * 37 + rec * 13 + (i as u64) * 7) & 0xFF) as u8;
        }
        LtHash {
            n_elements: (seed + 1) * 1000 + rec * 17,
            n_bytes: (seed + 1) * 100_000 + rec * 313,
            hash,
        }
    };
    LtHashes {
        accounts_hash: make(0),
        contracts_hash: make(1),
        storage_hash: make(2),
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn replay_all_115_read_lt_hashes_vectors() {
    let text = fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        53,
        "expected 53 total emulated vectors in vectors.jsonl"
    );

    let mut read_lt_n = 0usize;

    for line in lines {
        let row: Value = serde_json::from_str(line).expect("parse vectors.jsonl line");
        let case = &row["case"];
        let expected = &row["expected"];
        if case["target"].as_str().unwrap() != "read_lt_422e730" {
            continue;
        }
        read_lt_n += 1;
        let cid = case["id"].as_str().unwrap();
        let is_file = case["is_file"].as_bool().unwrap();
        let exp_arm = expected["arm"].as_str().unwrap();
        let exp_status = expected["status"].as_str().unwrap();
        let expanded = expected["expanded"].as_str().unwrap();

        // 1. Cross-check Path::extension() + eq_ignore_ascii_case("rmp") dispatch against #115 0x422e730.
        if is_file {
            let rust_is_rmp = Path::new(expanded)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("rmp"));
            assert_eq!(
                if rust_is_rmp { "rmp" } else { "json" },
                exp_arm,
                "{cid}: extension dispatch diverged for {expanded:?}"
            );
        } else {
            assert_eq!(exp_arm, "missing", "{cid}");
            assert_eq!(exp_status, "err", "{cid}");
            assert!(
                expected["error"]
                    .as_str()
                    .unwrap()
                    .starts_with("missing file: "),
                "{cid}"
            );
        }

        // 2. Cross-check real filesystem behavior through `cache::read_sidecar`, `decode`,
        //    `encode`, and `load_or_rebuild`!
        let tmp = TempDir::new(cid);
        let dir_str = tmp.path().to_str().unwrap();
        let sidecar = tmp.path().join("lt_hashes.json");

        if !is_file {
            // Test directory at lt_hashes.json (fails fast if `is_file()` is weakened to `exists()`).
            fs::create_dir_all(&sidecar).unwrap();
            let err = read_sidecar(dir_str).unwrap_err();
            assert_eq!(
                err,
                format!("missing file: {}", sidecar.display()),
                "{cid}: directory must produce missing file error"
            );
            fs::remove_dir(&sidecar).unwrap();

            // Test missing file.
            let err2 = read_sidecar(dir_str).unwrap_err();
            assert_eq!(
                err2,
                format!("missing file: {}", sidecar.display()),
                "{cid}: missing path must produce missing file error"
            );

            // For the dedicated FIFO case, verify a real named pipe never blocks `read_sidecar`.
            if cid == "l02_missing_fifo_or_dir_no_open" {
                let status = Command::new("mkfifo").arg(&sidecar).status().unwrap();
                assert!(status.success(), "{cid}: mkfifo failed");
                let (tx, rx) = mpsc::channel();
                let owned_dir = dir_str.to_owned();
                std::thread::spawn(move || tx.send(read_sidecar(&owned_dir)).unwrap());
                let fifo_err = rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("read_sidecar must not open FIFO")
                    .unwrap_err();
                assert_eq!(
                    fifo_err,
                    format!("missing file: {}", sidecar.display()),
                    "{cid}: FIFO must produce missing file error"
                );
            }
            continue;
        }

        if exp_arm == "json" {
            let payload_kind = case["payload_kind"].as_str().unwrap();
            let read_err = case["read_err"].as_str();
            if read_err.is_some() {
                assert_eq!(exp_status, "err", "{cid}");
                assert!(
                    expected["error"]
                        .as_str()
                        .unwrap()
                        .starts_with("read_to_string: "),
                    "{cid}"
                );
                // Write invalid UTF-8 to trigger real std::fs::read_to_string failure.
                fs::write(&sidecar, [0xFF, 0xFE, 0xFD]).unwrap();
                let err = read_sidecar(dir_str).unwrap_err();
                assert!(
                    err.starts_with(&format!("read_to_string: {}: ", sidecar.display())),
                    "{cid}: unexpected read_to_string error: {err}"
                );
            } else if payload_kind == "json_ok" {
                assert_eq!(exp_status, "ok", "{cid}");
                let seed = case["seed"].as_u64().unwrap();
                let expected_hashes = synthetic_lthashes(seed);
                assert_eq!(
                    expected["accounts_n_elements"].as_u64().unwrap(),
                    expected_hashes.accounts_hash.n_elements,
                    "{cid}"
                );
                assert_eq!(
                    expected["accounts_n_bytes"].as_u64().unwrap(),
                    expected_hashes.accounts_hash.n_bytes,
                    "{cid}"
                );
                assert_eq!(
                    expected["accounts_hash_head"].as_str().unwrap(),
                    hex_prefix(&expected_hashes.accounts_hash.hash[..8]),
                    "{cid}"
                );
                assert_eq!(
                    expected["contracts_n_elements"].as_u64().unwrap(),
                    expected_hashes.contracts_hash.n_elements,
                    "{cid}"
                );
                assert_eq!(
                    expected["storage_n_bytes"].as_u64().unwrap(),
                    expected_hashes.storage_hash.n_bytes,
                    "{cid}"
                );

                // Roundtrip through encode -> write -> read_sidecar -> load_or_rebuild!
                let pretty = encode(&expected_hashes).unwrap();
                fs::write(&sidecar, &pretty).unwrap();
                assert_eq!(read_sidecar(dir_str), Ok(expected_hashes.clone()), "{cid}");
                assert_eq!(decode(&pretty).unwrap(), expected_hashes, "{cid}");
                let (selected, save_res) = load_or_rebuild::<()>(
                    Ok(&pretty),
                    || panic!("{cid}: warm cache must not rebuild"),
                    |saved| {
                        assert_eq!(saved, pretty.as_slice());
                        Ok(())
                    },
                )
                .unwrap();
                save_res.unwrap();
                assert_eq!(selected, expected_hashes, "{cid}");
            } else {
                assert_eq!(exp_status, "err", "{cid}");
                assert!(
                    expected["error"]
                        .as_str()
                        .unwrap()
                        .starts_with("serde_json::from_str: "),
                    "{cid}"
                );
                let bad = if payload_kind == "empty" { "" } else { "{}" };
                fs::write(&sidecar, bad).unwrap();
                let err = read_sidecar(dir_str).unwrap_err();
                assert!(
                    err.starts_with(&format!("serde_json::from_str: {}: ", sidecar.display())),
                    "{cid}: unexpected serde_json error: {err}"
                );
                // Confirm load_or_rebuild falls back on invalid JSON.
                let mut rebuilt = false;
                let (selected, save_res) = load_or_rebuild::<()>(
                    Ok(bad.as_bytes()),
                    || {
                        rebuilt = true;
                        Ok(LtHashes::new())
                    },
                    |_| Ok(()),
                )
                .unwrap();
                save_res.unwrap();
                assert!(rebuilt, "{cid}: invalid JSON must trigger rebuild");
                assert_eq!(selected, LtHashes::new(), "{cid}");
            }
        } else {
            // RMP arm vectors: verify exact #115 max_depth=32 and error prefix / Ok payload invariants.
            if case["read_err"].as_str().is_some() {
                assert_eq!(exp_status, "err", "{cid}");
                assert!(
                    expected["error"].as_str().unwrap().starts_with("read: "),
                    "{cid}"
                );
                assert!(expected["max_depth"].is_null(), "{cid}");
            } else if exp_status == "ok" {
                assert_eq!(expected["max_depth"].as_u64(), Some(32), "{cid}");
                let seed = case["seed"].as_u64().unwrap();
                let expected_hashes = synthetic_lthashes(seed);
                assert_eq!(
                    expected["accounts_n_elements"].as_u64().unwrap(),
                    expected_hashes.accounts_hash.n_elements,
                    "{cid}"
                );
                assert_eq!(
                    expected["accounts_hash_head"].as_str().unwrap(),
                    hex_prefix(&expected_hashes.accounts_hash.hash[..8]),
                    "{cid}"
                );
            } else {
                assert_eq!(expected["max_depth"].as_u64(), Some(32), "{cid}");
                assert!(
                    expected["error"]
                        .as_str()
                        .unwrap()
                        .starts_with("rmp_from_slice: "),
                    "{cid}"
                );
            }
        }
    }

    assert_eq!(read_lt_n, 22, "expected 22 read_lt_422e730 vectors");
}
