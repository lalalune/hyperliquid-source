#![forbid(unsafe_code)]

use db_router::{Hub, Writer};
use global_constants::STATIC_CONFIG;
use node115_db::{db_hub::DbKind, rocks_db::PersistentShardKvStore};
use std::{collections::BTreeMap, hint::black_box, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Table {
    prefix: Vec<u8>,
    db: Arc<PersistentShardKvStore>,
    kind: DbKind,
}

// Only the tree entry stride is established by the target. The array split is
// a layout witness for the tree and its destructor, not a recovered type.
type Tree<const N: usize> = BTreeMap<[u32; 4], [u32; N]>;

struct Route<const N: usize> {
    pending: Option<Tree<N>>,
    table: Table,
    writer: Option<Writer>,
}

#[inline(never)]
fn route<const N: usize>(kind: DbKind, hub: &Hub) -> Route<N> {
    let shard = kind.shard();
    shard_router::force_build_mode();
    Route {
        pending: if kind.is_core_l1_tier() {
            Some(BTreeMap::new())
        } else {
            None
        },
        table: Table {
            prefix: shard_router::prefix(kind),
            db: hub.handles[&shard].clone(),
            kind,
        },
        writer: if shard_router::writers_disabled() || !kind.has_dhs_writer() {
            None
        } else {
            Some(Writer::daily(&format!("dhs/{kind:?}")).hourly())
        },
    }
}

// The target calls each tree destructor out of line. A second owner keeps the
// optimizer from folding it into the route's only cleanup edge.
#[inline(never)]
fn discard<const N: usize>(tree: Tree<N>) {
    drop(tree);
}

fn inspect<const N: usize>(hub: &Hub, dir: &str) {
    discard::<N>(black_box(BTreeMap::new()));
    for kind in black_box(DbKind::ALL) {
        let routed = black_box(route::<N> as fn(DbKind, &Hub) -> Route<N>)(kind, hub);
        assert_eq!(
            routed.pending.as_ref().map(BTreeMap::len),
            kind.is_core_l1_tier().then_some(0)
        );
        assert_eq!(routed.table.prefix, kind.prefix_bytes());
        assert_eq!(routed.table.kind, kind);
        assert_eq!(routed.table.db.shard(), kind.shard());
        assert_eq!(Arc::strong_count(&routed.table.db), 2);
        let name = kind.dhs_writer_name(STATIC_CONFIG.aws_name as u8);
        assert_eq!(routed.writer.is_some(), name.is_some());
        if let Some(writer) = routed.writer {
            assert_eq!(writer.root, format!("{dir}/hl/data/{}", name.unwrap()));
            assert!(writer.hour.is_some() && !writer.flush);
        }
    }
    assert!(hub.handles.values().all(|db| Arc::strong_count(db) == 1));
    println!("29 routes checked, tree entry {} bytes", 4 * (N + 4));
}

fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!([size_of::<Route<8>>(), size_of::<Table>()], [248, 40]);
    assert_eq!(
        [
            offset_of!(Route<8>, pending),
            offset_of!(Route<8>, table),
            offset_of!(Route<8>, writer),
            offset_of!(Hub, handles)
        ],
        [0, 32, 72, 24]
    );
    let dir = std::env::args().nth(1).expect("synthetic home path");
    let hub = Hub::fixture(&dir);
    inspect::<8>(&hub, &dir);
    inspect::<5>(&hub, &dir);
    inspect::<14>(&hub, &dir);
    inspect::<4>(&hub, &dir);
    println!("profile {}", STATIC_CONFIG.aws_name.as_str());
}
