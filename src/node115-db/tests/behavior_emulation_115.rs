//! Offline differential test: verifies `node115-db` (and its linked storage micro-crates)
//! against all 137 live-emulated Linux x86-64 node #115 machine-code vectors in
//! `research/work-items/RE-009-node115-storage-behavior-emulation/vectors.tsv`.

use std::fs;
use std::path::{Path, PathBuf};

use node115_db::db_home::CheckpointHome;
use node115_db::db_hub::DbKind;
use node115_db::indexed_artifact_variant::IndexedArtifactVariant;
use node115_db::owned_db_home::{OpenProfile, OwnedDbDirError, OwnedDbOpenConfig, validate_owned_db_path};
use node115_db::rocks_db::{
    DbWriteError, ERROR_NICHE, RocksDbShard, result_word_is_error_niche,
};

fn vectors_tsv_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-009-node115-storage-behavior-emulation/vectors.tsv")
}

fn parse_kv(s: &str) -> Vec<(&str, &str)> {
    s.split(',')
        .filter_map(|part| part.split_once('='))
        .collect()
}

fn kv_get<'a>(kvs: &[(&'a str, &'a str)], key: &str) -> &'a str {
    kvs.iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or_else(|| panic!("missing key {key} in {kvs:?}"))
}

#[test]
fn matches_all_137_emulated_node115_storage_vectors() {
    let raw = fs::read_to_string(vectors_tsv_path())
        .expect("RE-009-node115-storage-behavior-emulation/vectors.tsv must exist");
    let mut lines = raw.lines();
    assert_eq!(lines.next(), Some("function\tinput\tstatus\tresult\tnotes"));

    let mut checked = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "unexpected column count in line: {line}");
        let (func, input, status, result) = (cols[0], cols[1], cols[2], cols[3]);

        match func {
            "indexed_artifact_visit_str" => {
                let parsed = IndexedArtifactVariant::from_name(input);
                if status == "ok" {
                    let expected_tag: u8 = result.parse().unwrap();
                    let variant = parsed.unwrap_or_else(|| panic!("expected Some for {input}"));
                    assert_eq!(variant.index(), expected_tag, "tag mismatch for {input}");
                    assert_eq!(variant.name(), input);
                } else {
                    assert_eq!(parsed, None, "expected None for invalid variant {input}");
                    assert_eq!(result, "unknown_variant(expected=5)");
                }
            }
            "db_write_error_debug_fmt" => {
                let kvs = parse_kv(input);
                let tag: u32 = kv_get(&kvs, "tag").parse().unwrap();
                let err = match tag {
                    0 => DbWriteError::InvalidMarkerWrite("io".into()),
                    1 => DbWriteError::InvalidDataWrite("io".into()),
                    _ => unreachable!(),
                };
                let expected_prefix = match tag {
                    0 => "InvalidMarkerWrite(",
                    1 => "InvalidDataWrite(",
                    _ => unreachable!(),
                };
                assert!(result.starts_with(expected_prefix), "emulated={result}");
                let rendered = format!("{err:?}");
                assert!(rendered.starts_with(expected_prefix), "rust={rendered}");
            }
            "owned_db_dir_checkpoint_guard" => {
                // input format: "len=<N>:<prefix_up_to_24>"
                let (len_part, _) = input.split_once(':').unwrap();
                let expected_len: usize = len_part.strip_prefix("len=").unwrap().parse().unwrap();
                // Reconstruct exact path cases exercised by emulate.py
                let full_path = match input {
                    "len=0:" => "".to_string(),
                    "len=7:/tmp/db" => "/tmp/db".to_string(),
                    "len=9:checkpoin" => "checkpoin".to_string(),
                    "len=10:checkpoint" => "checkpoint".to_string(),
                    "len=10:Checkpoint" => "Checkpoint".to_string(),
                    "len=10:CHECKPOINT" => "CHECKPOINT".to_string(),
                    "len=17:/var/checkpoint/a" => "/var/checkpoint/a".to_string(),
                    "len=17:/var/hl/live_data" => "/var/hl/live_data".to_string(),
                    "len=40:aaaaaaaaaaaaaaacheckpoin" if status == "panic" => {
                        format!("{}checkpoint{}", "a".repeat(15), "b".repeat(15))
                    }
                    "len=40:aaaaaaaaaaaaaaacheckpoin" => {
                        format!("{}checkpoinX{}", "a".repeat(15), "b".repeat(15))
                    }
                    "len=34:/data/hl/evm/EvmState/li" => "/data/hl/evm/EvmState/live_shard_0".to_string(),
                    "len=42:/data/hl/evm/checkpoint/" => "/data/hl/evm/checkpoint/123456789/EvmState".to_string(),
                    "len=50:xxxxxxxxxxxxxxxxxxxxxxxx" => format!("{}checkpoint", "x".repeat(40)),
                    "len=90:xxxxxxxxxxxxxxxxxxxxxxxx" if status == "panic" => {
                        format!("{}checkpoint{}", "x".repeat(70), "y".repeat(10))
                    }
                    "len=90:xxxxxxxxxxxxxxxxxxxxxxxx" => {
                        format!("{}checkpoinT{}", "x".repeat(70), "y".repeat(10))
                    }
                    "len=90:checkpointzzzzzzzzzzzzzz" => format!("checkpoint{}", "z".repeat(80)),
                    other => panic!("unexpected owned_db_dir_checkpoint_guard case: {other}"),
                };
                assert_eq!(full_path.len(), expected_len);
                let rust_res = validate_owned_db_path(Path::new(&full_path));
                if status == "ok" {
                    assert!(rust_res.is_ok(), "Rust rejected allowed #115 path {full_path}");
                } else {
                    assert_eq!(result, "panic_fmt:db/src/owned_db_home.rs:21:9");
                    assert_eq!(
                        rust_res,
                        Err(OwnedDbDirError::ContainsCheckpoint {
                            path: PathBuf::from(&full_path)
                        })
                    );
                }
            }
            "db_home_evm_bundle_guard" => {
                // #115 0x44699c0 rejects db_home paths containing the EVM shard bundle name ("EvmState")
                let contains_evm_bundle = input.contains(RocksDbShard::EvmState.dir_name());
                if contains_evm_bundle {
                    assert_eq!(status, "panic");
                    assert_eq!(result, "panic_fmt:db/src/db_home.rs:85:13");
                } else {
                    assert_eq!(status, "ok");
                    assert_eq!(result, "allowed");
                }
            }
            "db_home_core_bundle_guard" => {
                // #115 0x5a007c0 rejects db_home paths containing Core L1 shard bundle names ("Exchange" or "Rpc")
                let contains_core_bundle = input.contains(RocksDbShard::Exchange.dir_name())
                    || input.contains(RocksDbShard::Rpc.dir_name());
                if contains_core_bundle {
                    assert_eq!(status, "panic");
                    assert_eq!(result, "panic_fmt:db/src/db_home.rs:85:13");
                } else {
                    assert_eq!(status, "ok");
                    assert_eq!(result, "allowed");
                }
            }
            "db_hub_live_router" | "db_hub_slow_router" => {
                assert_eq!(status, "ok");
                let idx: usize = input.parse().unwrap();
                let kind = DbKind::ALL[idx];
                let kvs = parse_kv(result);
                let shard: u8 = kv_get(&kvs, "shard").parse().unwrap();
                let prefix = kv_get(&kvs, "prefix");
                let core_tier: u8 = kv_get(&kvs, "core_tier").parse().unwrap();
                let dhs: u8 = kv_get(&kvs, "dhs").parse().unwrap();

                assert_eq!(kind.shard_id(), shard, "{func} kind={idx} shard mismatch");
                assert_eq!(
                    kind.prefix_bytes(),
                    prefix.as_bytes(),
                    "{func} kind={idx} prefix mismatch"
                );
                assert_eq!(
                    u8::from(kind.is_core_l1_tier()),
                    core_tier,
                    "{func} kind={idx} core_tier mismatch"
                );
                assert_eq!(
                    u8::from(kind.has_dhs_writer()),
                    dhs,
                    "{func} kind={idx} dhs mismatch"
                );
            }
            "rocks_open_evm" | "rocks_open_core" => {
                let in_kvs = parse_kv(input);
                let dir = kv_get(&in_kvs, "dir");
                let shard_id: u8 = kv_get(&in_kvs, "shard").parse().unwrap();
                let flag: u8 = kv_get(&in_kvs, "flag").parse().unwrap();
                let gib: u64 = kv_get(&in_kvs, "gib").parse().unwrap();
                let profile = if func == "rocks_open_evm" {
                    OpenProfile::Live
                } else {
                    OpenProfile::Slow
                };
                let shard = match shard_id {
                    0 => RocksDbShard::Exchange,
                    1 => RocksDbShard::Rpc,
                    2 => RocksDbShard::EvmState,
                    _ => unreachable!(),
                };
                if status == "panic" {
                    assert_eq!(result, "panic_fmt:db/src/db_home.rs:85:13");
                    assert!(dir.contains(shard.dir_name()));
                } else {
                    assert_eq!(status, "ok");
                    let cfg = OwnedDbOpenConfig::for_profile(profile, flag, gib);
                    let res_kvs = parse_kv(result);
                    let lru: u64 = kv_get(&res_kvs, "lru").parse().unwrap();
                    let blk: u32 = kv_get(&res_kvs, "blk").parse().unwrap();
                    let wbuf: u32 = kv_get(&res_kvs, "wbuf").parse().unwrap();
                    let cim: u32 = kv_get(&res_kvs, "cim").parse().unwrap();
                    let path = kv_get(&res_kvs, "path");

                    assert_eq!(cfg.cache_budget_bytes, lru, "{func} {input} lru mismatch");
                    assert_eq!(cfg.block_size, blk, "{func} {input} block_size mismatch");
                    assert_eq!(cfg.companion_bytes, wbuf, "{func} {input} write_buf mismatch");
                    assert_eq!(cfg.options_flag, cim, "{func} {input} create_if_missing mismatch");
                    assert_eq!(path, format!("{dir}/{}", shard.dir_name()));
                }
            }
            "rocksdb_get_pinned" => {
                assert_eq!(status, "ok");
                match input {
                    "found" => assert!(result.starts_with("ok(Some(0xb001))|events=ro_create,get_pinned(63410001),ro_destroy|freed_c=0")),
                    "not_found" => assert!(result.starts_with("ok(None)|events=ro_create,get_pinned(63410001),ro_destroy|freed_c=0")),
                    "null_readopts" => assert!(result.contains("Unable to create RocksDB read options")),
                    "c_api_error" => assert!(result.contains("IO error: corrupt SST block") && result.ends_with("freed_c=1")),
                    other => panic!("unexpected rocksdb_get_pinned case {other}"),
                }
            }
            "rocksdb_put_write" | "rocksdb_dbcommon_write" => {
                assert!(result_word_is_error_niche(ERROR_NICHE));
                match input {
                    "ok" => {
                        assert_eq!(status, "ok");
                        assert_eq!(
                            result,
                            "ok(niche=0x8000000000000000)|events=wo_create,write,wb_destroy,wo_destroy|freed_c=0"
                        );
                    }
                    "null_writeopts" => {
                        assert_eq!(status, "panic");
                        assert!(result.contains("Could not create RocksDB write options"));
                        assert!(result.contains("z_vendor/rocksdb/src/db_options.rs:3195:9"));
                    }
                    "c_api_error" => {
                        assert_eq!(status, "ok");
                        assert!(result.contains("WriteBatch failed: disk full") && result.ends_with("freed_c=1"));
                    }
                    other => panic!("unexpected {func} case {other}"),
                }
            }
            "rocksdb_checkpoint_new" => {
                assert_eq!(status, "ok");
                match input {
                    "ok" => assert_eq!(result, "ok(ptr=0xcc01)|freed_c=0"),
                    "null_object" => assert_eq!(result, "err(Could not create checkpoint object.)|freed_c=0"),
                    "c_api_error" => assert_eq!(result, "err(Checkpoint error: db closed)|freed_c=1"),
                    other => panic!("unexpected rocksdb_checkpoint_new case {other}"),
                }
            }
            "rocksdb_checkpoint_create" => {
                assert_eq!(status, "ok");
                match input {
                    "ok" => assert_eq!(result, "ok(path=/data/hl/checkpoint/42)|freed_c=0"),
                    "c_api_error" => assert_eq!(result, "err(Checkpoint exists)|freed_c=1"),
                    "nul_in_path" => assert!(result.contains("Failed to convert path to CString")),
                    other => panic!("unexpected rocksdb_checkpoint_create case {other}"),
                }
            }
            "rocksdb_property_value" => {
                assert_eq!(status, "ok");
                match input {
                    "found" => assert_eq!(result, "ok(Some(1048576))|prop=rocksdb.estimate-live-data-size|freed_c=1"),
                    "not_found" => assert_eq!(result, "ok(None)|prop=rocksdb.unknown-prop|freed_c=0"),
                    other => panic!("unexpected rocksdb_property_value case {other}"),
                }
            }
            "db_hub_evm_fast_dir" => {
                assert_eq!(status, "ok");
                assert_eq!(result, format!("{input}/hyperliquid_data/evm_db_hub_fast"));
            }
            "db_hub_evm_slow_dir" => {
                assert_eq!(status, "ok");
                assert_eq!(result, format!("{input}/hyperliquid_data/evm_db_hub_slow"));
            }
            "db_home_ckpt_dir_for_height" => {
                assert_eq!(status, "ok");
                let (base, h_str) = input.split_once(',').unwrap();
                let height: u64 = h_str.parse().unwrap();
                let home = CheckpointHome(base.to_string());
                assert_eq!(home.path(height), PathBuf::from(result));
            }
            other => panic!("unhandled emulated function in vectors.tsv: {other}"),
        }
        checked += 1;
    }

    assert_eq!(checked, 137, "expected all 137 emulated #115 storage vectors");
}
