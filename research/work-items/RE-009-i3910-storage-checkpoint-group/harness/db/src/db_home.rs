use crate::owned_db_home::Owned;
use crate::rocks_db::RocksDbShard;
use anyhow::Result;
use std::fmt;

#[inline]
fn outer_dir<H: fmt::Display>(home: &H) -> String {
    format!("{home}/checkpoint")
}

/// 0x4468e30: the rows of all complete checkpoints, highest first.
pub fn scan<H: fmt::Display>(home: &H) -> Result<Vec<(String, u64)>> {
    let outer = outer_dir(home);
    if !base::fu::is_dir(&outer) {
        return Err(base::err!("checkpoint outer dir does not exist {outer}"));
    }




    let entry_names  = base::fu::directories(&outer)?;
    let mut paths = base::fu::numeric_paths(entry_names.clone(), &outer, None);
    if paths.is_empty() {
        return Err(base::err!("no checkpoints to load: {entry_names:?}"));
    }
    paths.reverse();
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for path in &paths {
        let Some(height) = path.split('/').next_back().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        if complete(path) {
            accepted.push((path.clone(), height));
        } else {
            let _ = base::build_mode::arguments();
            let _ = base::build_mode::arguments();
            rejected.push(path);
        }
    }
    if accepted.is_empty() {
        Err(base::err!("unable to load any current checkpoint from {paths:?} {rejected:?}"))
    } else {
        let _ = base::build_mode::arguments();
        Ok(accepted)
    }
}

#[inline]
fn complete(path: &str) -> bool {
    base::fu::is_file(&format!("{path}/CHECKPOINT_COMPLETE"))
        || RocksDbShard::EvmState.is_checkpoint_complete(path)
}

/// 0x25d3f20 and 0x59ffa30
pub fn find_height<H: fmt::Display>(home: &H, height: u64) -> Option<(String, u64)> {
    let _ = base::build_mode::arguments();
    match scan(home) {
        Ok(rows) => rows.into_iter().find(|(_, h)| *h == height),
        Err(_error) => {
            let _ = base::build_mode::arguments();
            None
        }
    }
}

/// 0x5a007c0 (core shards) and 0x44699c0 (EvmState), panic at db/src/db_home.rs:85:13.












pub(crate) fn check_db_home<H: Shards>(home: &H) {
    let dir = home.to_string();
    for shard in H::shards() {
        if dir.contains(&shard.to_string()) {

            panic!("db_home contains db_bundle in path: {shard:?}");
        }
    }
}

/// The shards that a home holds.
pub trait Shards: fmt::Display {
    type List: IntoIterator<Item = RocksDbShard>;
    const BLOCK: usize;
    const CACHE_GIB: usize;
    fn shards() -> Self::List;
}

impl Shards for DbHome {
    type List = std::iter::Once<RocksDbShard>;
    const BLOCK: usize = 16 << 10;
    const CACHE_GIB: usize = 2;
    fn shards() -> Self::List {
        std::iter::once(RocksDbShard::EvmState)
    }
}

pub fn check_evm_home(home: &DbHome) {
    check_db_home(home);
}

#[derive(Clone)]
pub struct DbHome(pub String);

impl fmt::Display for DbHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

impl DbHome {
    pub fn base(&self) -> String {
        format!("{self}/checkpoint")
    }

    /// 0x1692ab0
    pub(crate) fn checkpoint_dir(&self, height: u64) -> String {
        format!("{}/{height}", self.base())
    }
}

#[inline]
fn height_dir<H: fmt::Display>(height: u64, home: &H) -> String {
    format!("{}/{height}", outer_dir(home))
}

fn hashes_path(dir: &str) -> String {
    format!("{dir}/lt_hashes.json")
}

const HEIGHT_FILE: &str = "cp_checkpoint_height";

/// 0x44681e0
pub fn restore<H: Shards>(row: &(String, u64), input: Owned<H>, keep: bool) -> Owned<H> {
    let live = input.home.to_string();
    let _ = base::build_mode::arguments();












































































































































    base::fu::ensure_dir_exist(&live)     .unwrap();
    for shard in H::shards() {
        let src = shard.dir_in(&row.0);


            base::fu::copy_dir_with_options(&src, &live, true)                        .unwrap();
        if keep {
            let dir = height_dir(row.1, &input.home);
            let dst = shard.dir_in(&dir);
            if !shard.is_checkpoint_complete(&dir) {






                    base::fu::copy_dir_with_options(&src, &dst, true)                                   .unwrap();
                shard.mark_checkpoint_complete(&dir);
                let _ = base::build_mode::arguments();
                let source = hashes_path(&row.0);
                if base::fu::is_file(&source) {


                            base::fu::copy_file(&source, &hashes_path(&dir))
                                .unwrap();
                }
            }
        }
    }


    if let Err(_error) =  base::fu::savep(&row.1, &format!("{live}/{HEIGHT_FILE}")) {}
    let _ = base::build_mode::arguments();
    input
}
