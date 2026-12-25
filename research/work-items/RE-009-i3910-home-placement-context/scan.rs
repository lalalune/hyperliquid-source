// Adapted from RE-009-i3910-home-scan/scan.rs (MIT). Copy under work/ to build.
#![forbid(unsafe_code)]
#[path = "../../src/node115-base/src/limited_display.rs"]
mod limited;
use checkpoint_scan::{canonical, directories};
use limited::LimitedDisplay;
use markers::{is_dir, is_file};
use node115_db::db_home::CheckpointHome as Home;
use node115_db::{db_home::DbHome, rocks_db::RocksDbShard};
use std::{fs, hint::black_box, path::Path};

use std::sync::LazyLock;
#[path = "../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Keep both call contexts in one crate. The const parameter separates the
// marker probe instantiations and has no effect on the acceptance predicate.
macro_rules! scan_body {
    ($home:ident, $inline:literal) => {{
        let outer = outer_dir($home);
        if !is_dir(&outer) {
            return Err(anyhow::Error::msg(format!(
                "{}",
                LimitedDisplay(format_args!("checkpoint outer dir does not exist {outer}"))
            )));
        }
        let names = directories(&outer)?;
        let mut paths = canonical(names.clone(), &outer, None);
        if paths.is_empty() {
            return Err(anyhow::Error::msg(format!(
                "{}",
                LimitedDisplay(format_args!("no checkpoints to load: {names:?}"))
            )));
        }
        paths.reverse();
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        for path in &paths {
            let Some(height) = path
                .split('/')
                .next_back()
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if complete::<$inline>(path) {
                accepted.push((path.clone(), height));
            } else {
                let _ = &*BUILD_MODE;
                let _ = &*BUILD_MODE;
                rejected.push(path);
            }
        }
        if accepted.is_empty() {
            Err(anyhow::Error::msg(format!(
                "{}",
                LimitedDisplay(format_args!(
                    "unable to load any current checkpoint from {paths:?} {rejected:?}"
                ))
            )))
        } else {
            let _ = &*BUILD_MODE;
            Ok(accepted)
        }
    }};
}

#[inline(never)]
fn scan(home: &Home) -> anyhow::Result<Vec<(String, u64)>> {
    scan_body!(home, false)
}

#[inline(always)]
fn collect(home: &Home) -> anyhow::Result<Vec<(String, u64)>> {
    scan_body!(home, true)
}

#[inline(never)]
fn exact<const INLINE: bool>(home: &Home, height: u64) -> Option<(String, u64)> {
    let _ = &*BUILD_MODE;
    match if INLINE { collect(home) } else { scan(home) } {
        Ok(rows) => rows.into_iter().find(|(_, h)| *h == height),
        Err(_error) => {
            let _ = &*BUILD_MODE;
            None
        }
    }
}

fn main() {
    // Keep a variable shard input without taking the marker function address.
    for (shard, suffix) in black_box([
        (RocksDbShard::EvmState, "EVMSTATE"),
        (RocksDbShard::Exchange, "EXCHANGE"),
        (RocksDbShard::Rpc, "RPC"),
    ]) {
        assert_eq!(
            marker(shard, "fixture"),
            format!("fixture/CHECKPOINT_COMPLETE_{suffix}"),
        );
    }
    black_box(checkpoint_scan::add_row as fn(&mut Vec<(String, u64)>, String, u64));
    black_box(scan as fn(&Home) -> anyhow::Result<Vec<(String, u64)>>);
    let root = std::env::args().nth(1).unwrap();
    assert!(fs::read_dir(&root).unwrap().next().is_none());
    let home = Home(root.clone());
    let inline = black_box(exact::<true> as fn(&Home, u64) -> Option<(String, u64)>);
    let exact = black_box(exact::<false> as fn(&Home, u64) -> Option<(String, u64)>);
    let db = DbHome::new(Path::new(&root)).unwrap();
    let outer = db.checkpoint_subdir();
    let compare = || match (scan(&home), db.scan_checkpoints()) {
        (Ok(rows), Ok(expected)) => {
            assert_eq!(rows.len(), expected.len());
            for ((path, height), row) in rows.iter().zip(expected) {
                assert_eq!(Path::new(path), row.path);
                assert_eq!(*height, row.height);
            }
            println!(
                "completed {:?}",
                rows.iter().map(|r| r.1).collect::<Vec<_>>()
            );
        }
        (Err(a), Err(b)) => {
            assert_eq!(a.to_string(), b.to_string());
            println!("{}", a.to_string().replace(&root, "<home>"));
        }
        _ => panic!("scan disagreement"),
    };
    compare();
    fs::create_dir(&outer).unwrap();
    compare();
    fs::create_dir(outer.join("3x")).unwrap();
    fs::create_dir(outer.join("18446744073709551616")).unwrap();
    fs::write(outer.join("2"), b"").unwrap();
    compare();
    for name in ["007", "+7", "7", "0", "10", "18446744073709551615"] {
        fs::create_dir(outer.join(name)).unwrap();
    }
    fs::write(outer.join("007/CHECKPOINT_COMPLETE"), b"").unwrap();
    fs::create_dir(outer.join("10/CHECKPOINT_COMPLETE")).unwrap();
    compare();
    assert!(exact(&home, black_box(7)).is_none());
    assert!(inline(&home, black_box(7)).is_none());
    fs::write(outer.join("10/CHECKPOINT_COMPLETE_EXCHANGE"), b"").unwrap();
    fs::write(outer.join("7/CHECKPOINT_COMPLETE_EVMSTATE"), b"").unwrap();
    fs::write(outer.join("0/CHECKPOINT_COMPLETE"), b"").unwrap();
    compare();
    let rows = scan(&home).unwrap();
    assert_eq!(rows.iter().map(|r| r.1).collect::<Vec<_>>(), [7, 7, 7, 0]);
    assert_eq!(exact(&home, black_box(7)).unwrap(), rows[0]);
    assert!(exact(&home, black_box(10)).is_none());
    assert_eq!(exact(&home, black_box(0)).unwrap(), rows[3]);
    for height in [0, 7, 10, u64::MAX] {
        assert_eq!(inline(&home, height), exact(&home, height));
    }
    fs::write(outer.join("18446744073709551615/CHECKPOINT_COMPLETE"), b"").unwrap();
    compare();
    let max = inline(&home, u64::MAX).unwrap();
    assert_eq!(max.1, u64::MAX);
    assert_eq!(max, exact(&home, u64::MAX).unwrap());
    println!("PASS both selectors, marker names, aliases, range and rejection cases");
}

#[inline]
fn complete<const INLINE: bool>(path: &str) -> bool {
    is_file(&format!("{path}/CHECKPOINT_COMPLETE"))
        || is_file(&marker(RocksDbShard::EvmState, path))
}

#[inline(never)]
pub fn marker(shard: node115_db::rocks_db::RocksDbShard, path: &str) -> String {
    let name = shard.to_string();
    let root = path;
    format!("{root}/CHECKPOINT_COMPLETE_{}", name.to_uppercase())
}

#[inline]
fn outer_dir(home: &Home) -> String {
    format!("{home}/checkpoint")
}
