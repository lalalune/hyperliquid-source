#![forbid(unsafe_code)]
//! Offline node #115 projection of the blocks, transactions and numbers group.
use db_router::{Hub, Writer};
use global_constants::STATIC_CONFIG;
use node115_db::{
    db_hub::DbKind,
    rocks_db::{PersistentShardKvStore, RocksDbShard},
};
use std::{
    collections::BTreeMap,
    hint::black_box,
    mem::offset_of,
    sync::{Arc, LazyLock},
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static BUILD_MODE: LazyLock<String> =
    LazyLock::new(|| dir_lifetime::build_mode::build_mode(std::env::args()));

struct Table {
    prefix: Vec<u8>,
    db: Arc<PersistentShardKvStore>,
    kind: DbKind,
}

// Destruction order comes from the landing pads of the group constructor.
// The array split only witnesses the footprint of an unused pending tree.
struct Route<const N: usize> {
    table: Table,
    writer: Option<Writer>,
    pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
}

#[inline(never)]
fn route<const N: usize>(kind: DbKind, hub: &Hub) -> Route<N> {
    let shard = match kind.shard_id() {
        0 => RocksDbShard::Exchange,
        1 => RocksDbShard::Rpc,
        _ => RocksDbShard::EvmState,
    };
    LazyLock::force(&BUILD_MODE);
    let pending = kind.is_core_l1_tier().then(BTreeMap::new);
    Route {
        table: Table {
            prefix: kind.prefix_bytes().to_vec(),
            db: hub.handles[&shard].clone(),
            kind,
        },
        writer: kind
            .dhs_writer_name(STATIC_CONFIG.aws_name as u8)
            .map(|name| Writer::daily(&name).hourly()),
        pending,
    }
}

struct Index {
    receipts: Writer,
    txs: Route<8>,
    numbers: Route<8>,
    blocks: Route<4>,
}

#[inline(never)]
fn index(hub: &Hub, blocks: Route<4>) -> Index {
    Index {
        txs: route(DbKind::EvmTxs, hub),
        numbers: route(DbKind::EvmBlockNumbers, hub),
        blocks,
        receipts: {
            let mut writer = Writer::daily("evm_block_and_receipts").hourly();
            writer.flush = true;
            writer
        },
    }
}

fn hourly(writer: &Writer, dir: &str, name: &str, flag: bool) {
    assert_eq!(writer.root, format!("{dir}/hl/data/{name}"));
    let hour = writer.hour.unwrap();
    assert!(hour < 24);
    assert_eq!(
        writer.liner.path,
        format!(
            "{}/hourly/{}/{hour}",
            writer.root,
            writer.date.format("%Y%m%d")
        )
    );
    assert_eq!(writer.flush, flag);
}

fn check<const N: usize>(
    route: &Route<N>,
    hub: &Hub,
    dir: &str,
    kind: DbKind,
    prefix: &[u8; 2],
    dhs: bool,
) {
    assert_eq!(size_of::<Route<N>>(), 248);
    assert_eq!(
        [
            offset_of!(Route<N>, pending),
            offset_of!(Route<N>, table),
            offset_of!(Route<N>, writer)
        ],
        [0, 32, 72]
    );
    assert_eq!(route.table.kind, kind);
    assert_eq!(route.table.prefix, prefix);
    assert!(Arc::ptr_eq(
        &route.table.db,
        &hub.handles[&RocksDbShard::Rpc]
    ));
    assert!(route.pending.is_none());
    assert_eq!(route.writer.is_some(), dhs);
    if let Some(w) = &route.writer {
        hourly(w, dir, &format!("dhs/{kind:?}"), false);
    }
}

fn main() {
    assert_eq!(size_of::<Writer>(), 176);
    assert_eq!(offset_of!(Writer, flush), 170);
    assert_eq!(size_of::<Index>(), 920);
    assert_eq!(
        [
            offset_of!(Index, txs),
            offset_of!(Index, numbers),
            offset_of!(Index, blocks),
            offset_of!(Index, receipts)
        ],
        [0, 248, 496, 744]
    );
    let dir = std::env::args().nth(1).unwrap();
    let profile = std::env::args().nth(2).unwrap();
    assert_eq!(std::env::var("HOME").unwrap(), dir);
    let hub = Hub::fixture(&dir);
    assert_eq!(STATIC_CONFIG.aws_name.as_str(), profile);
    let dhs = match profile.as_str() {
        "NvTestnet" | "NvMainnet" => true,
        "SoloTestnet" | "Ea2" | "RpcMainnet2" | "SoloSandbox" => false,
        _ => panic!("unknown test profile"),
    };
    for _ in 0..2 {
        let blocks = black_box(route::<4> as fn(DbKind, &Hub) -> Route<4>)(DbKind::EvmBlocks, &hub);
        let group = black_box(index as fn(&Hub, Route<4>) -> Index)(&hub, blocks);
        assert_eq!(Arc::strong_count(&hub.handles[&RocksDbShard::Rpc]), 4);
        check(&group.txs, &hub, &dir, DbKind::EvmTxs, b"Et", dhs);
        check(
            &group.numbers,
            &hub,
            &dir,
            DbKind::EvmBlockNumbers,
            b"En",
            dhs,
        );
        check(&group.blocks, &hub, &dir, DbKind::EvmBlocks, b"Eb", dhs);
        hourly(&group.receipts, &dir, "evm_block_and_receipts", true);
        drop(group);
        assert!(hub.handles.values().all(|db| Arc::strong_count(db) == 1));
    }
    println!(
        "{profile} layout 920, DHS {dhs}, receipts hourly +0xaa set, two acquisition and release cycles"
    );
}
