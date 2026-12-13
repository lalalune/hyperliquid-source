#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use node115_db::rocks_db::RocksDbShard;
use std::fmt;
use std::hint::black_box;
use std::path::Path;
use storage_guards::CoreHome;

struct OwnedHome(String);

impl fmt::Display for OwnedHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

#[inline(never)]
fn check_db_home_evm(home: &OwnedHome) {
    let path = home.to_string();
    for shard in [RocksDbShard::EvmState] {
        if path.contains(&shard.to_string()) {
            panic!("db_home contains db_bundle in path: {shard:?}");
        }
    }
}

#[inline(never)]
fn check_db_home_core(home: &CoreHome) {
    let path = home.to_string();
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
        if path.contains(&shard.to_string()) {
            panic!("db_home contains db_bundle in path: {shard:?}");
        }
    }
}

fn main() {
    let shard = black_box(RocksDbShard::EvmState);
    let dir = black_box(String::from("fixture"));
    check_db_home_evm(&black_box(OwnedHome(dir.clone())));
    check_db_home_core(&black_box(CoreHome::Custom(dir.clone())));
    black_box(CoreHome::Default);
    let mut markers = Vec::new();
    for root in black_box([dir]).iter() {
        markers.reserve(1);
        markers.push(shard.checkpoint_complete_marker_path(Path::new(root)));
    }
    black_box(markers);
    inspect_routes();
}

// Exercise the same twenty-nine names and the configuration gate without opening a writer.
#[inline(never)]
fn inspect_routes() {
    for kind in node115_db::db_hub::DbKind::ALL {
        let prefix = std::str::from_utf8(kind.prefix_bytes()).unwrap();
        let enabled = (0..=u8::MAX)
            .map(|byte| match kind.dhs_writer_name(byte) {
                Some(name) => {
                    assert_eq!(name, format!("dhs/{kind:?}"));
                    '1'
                }
                None => '0',
            })
            .collect::<String>();
        println!(
            "{}\t{kind:?}\t{prefix}\t{}\t{enabled}",
            kind as u8,
            kind.shard_id()
        );
    }
}
