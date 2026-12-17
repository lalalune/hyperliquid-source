#![forbid(unsafe_code)]
use hub_ownership::{EvmHome, Owned, is_dir, open_directory};
use node115_db::rocks_db::RocksDbShard::EvmState;
use std::{collections::BTreeMap, fs, hint::black_box, sync::LazyLock};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));
use copy_evm::{copy, copy_file, is_file, touch};
use node115_db::db_home::COPY_HEIGHT_FILE as HEIGHT;
use node115_db::rocks_db::RocksDbShard;
struct Row {
    path: String,
    height: u64,
}
#[inline(never)]
fn marker(shard: RocksDbShard, dir: &str) -> String {
    let name = shard.to_string();
    let root = dir;
    format!("{root}/CHECKPOINT_COMPLETE_{}", name.to_uppercase())
}
#[inline(never)]
#[track_caller]
fn write_height(value: &u64, path: &str) -> anyhow::Result<()> {
    let bytes = format!("{value}");
    copy_evm::write_file(&bytes, path)?;
    Ok(())
}
#[inline(always)]
fn ensure(dir: &str) -> anyhow::Result<()> {
    if !is_dir(dir) {
        fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}
#[inline]
fn dest(height: u64, home: &EvmHome) -> String {
    format!("{}/{height}", format!("{home}/checkpoint"))
}
use copy_evm::shard_path;
use copy_evm::side;
#[inline(never)]
fn restore(row: &Row, input: Owned<EvmHome>, mode: bool) -> Owned<EvmHome> {
    let live = input.home.to_string();
    let _ = &*BUILD_MODE;
    ensure(&live).unwrap();
    for shard in [EvmState] {
        let src = shard_path(shard, &row.path);
        copy(&src, &live, true).unwrap();
        if mode {
            let dir = dest(row.height, &input.home);
            let dst = shard_path(shard, &dir);
            if !complete(shard, &dir) {
                copy(&src, &dst, true).unwrap();
                let _ = touch(&marker(shard, &dir));
                let _ = &*BUILD_MODE;
                let source = side(&row.path);
                if is_file(&source) {
                    copy_file(&source, &side(&dir)).unwrap();
                }
            }
        }
    }
    let _ = write_height(&row.height, &format!("{live}/{HEIGHT}"));
    let _ = &*BUILD_MODE;
    input
}
#[inline(always)]
fn complete(shard: RocksDbShard, path: &str) -> bool {
    is_file(&marker(shard, path))
}
fn reserve(root: &str) -> Owned<EvmHome> {
    let path = format!("{root}/{EvmState}");
    Owned {
        home: EvmHome(root.to_owned()),
        dirs: BTreeMap::from([(EvmState, open_directory(path))]),
    }
}

mod fixture;

fn main() {
    black_box(write_height as fn(&u64, &str) -> anyhow::Result<()>);
    black_box(marker as fn(RocksDbShard, &str) -> String);
    fixture::check(black_box(
        restore as fn(&Row, Owned<EvmHome>, bool) -> Owned<EvmHome>,
    ));
}
