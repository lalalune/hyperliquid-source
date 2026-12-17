#![forbid(unsafe_code)]

use db_router::Writer;
use std::sync::LazyLock;
use std::{collections::BTreeMap, hint::black_box, sync::Arc};
static BUILD_MODE: LazyLock<String> =
    LazyLock::new(|| dir_lifetime::build_mode::build_mode(std::env::args()));
use global_constants::STATIC_CONFIG;
use node115_db::{
    db_hub::DbKind,
    rocks_db::{PersistentShardKvStore, RocksDbShard},
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use db_router::Hub;

struct Table {
    prefix: Vec<u8>,
    db: Arc<PersistentShardKvStore>,
    kind: DbKind,
}

// Only entry stride is established. The split into arrays is a layout
// witness for the empty tree and its destructor, never a serialized type.
struct Route<const N: usize> {
    table: Table,
    writer: Option<Writer>,
    pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
}

#[inline(always)]
fn assemble<const N: usize>(
    table: Table,
    writer: Option<Writer>,
    pending: Option<BTreeMap<[u32; 4], [u32; N]>>,
) -> Route<N> {
    Route {
        table,
        writer,
        pending,
    }
}
#[inline(never)]
fn route<const N: usize>(kind: DbKind, hub: &Hub) -> Route<N> {
    use DbKind::*;
    use global_constants::AwsName::*;
    let writer_kind = kind;
    let shard = match kind {
        Candle
        | FundingLedgerUpdates
        | NonFundingLedgerUpdates
        | BoleInterest
        | PortfolioSamples
        | UserFills
        | AssetTrades
        | LegacyRewardHistory
        | FundingHistory
        | AssetCtxHistory
        | OrderHistory
        | UserTwapSliceFills
        | TwapHistory
        | UserPositionSamples
        | UserAggregatedFills
        | SpotEvents
        | GovProposals
        | DelegatorEvents
        | DelegatorRewardHistory
        | ValidatorBucketStats
        | SettledOutcomes
        | SettledQuestions => RocksDbShard::Exchange,
        ExplorerUserTxs | EvmTxs | EvmBlockNumbers | EvmBlocks => RocksDbShard::Rpc,
        EvmStateAccounts | EvmStateContracts | EvmStateStorage => RocksDbShard::EvmState,
    };
    // The three writer kinds immediately precede the post-EVM boundary.
    const AFTER_EVM: u8 = EvmBlocks as u8 + 1;
    const FIRST_OFFSET: u8 = (EvmTxs as u8).wrapping_sub(AFTER_EVM);
    let cache = match shard {
        RocksDbShard::EvmState => {
            let _ = &*BUILD_MODE;
            false
        }
        _ => {
            let _ = &*BUILD_MODE;
            kind.is_core_l1_tier()
        }
    };
    let pending = if cache { Some(BTreeMap::new()) } else { None };
    let table = Table {
        prefix: kind.prefix_bytes().to_vec(),
        db: hub.handles[&shard].clone(),
        kind,
    };
    assemble(
        table,
        if !matches!(
            typed_route::profile(),
            Ea2 | SoloTestnet
                | SoloMainnet
                | LockerTestnet
                | LockerMainnet
                | RpcTestnet
                | RpcSandbox
                | RpcMainnet
                | RpcMainnet2
                | SoloSandbox
        ) && !((kind as u8).wrapping_sub(AFTER_EVM) < FIRST_OFFSET)
        {
            Some(Writer::daily(&format!("dhs/{writer_kind:?}")).hourly())
        } else {
            None
        },
        pending,
    )
}
fn main() {
    use std::mem::{offset_of, size_of};
    println!(
        "sizes {} {} {} {} offsets {} {} {} {}",
        size_of::<Route<8>>(),
        size_of::<Writer>(),
        size_of::<db_router::Liner>(),
        size_of::<Table>(),
        offset_of!(Route<8>, pending),
        offset_of!(Route<8>, table),
        offset_of!(Route<8>, writer),
        offset_of!(Hub, handles)
    );
    assert_eq!(
        [
            size_of::<Route<8>>(),
            size_of::<Writer>(),
            size_of::<db_router::Liner>(),
            size_of::<Table>()
        ],
        [248, 176, 80, 40]
    );
    assert_eq!(
        [
            offset_of!(Route<8>, pending),
            offset_of!(Route<8>, table),
            offset_of!(Route<8>, writer),
            offset_of!(Hub, handles)
        ],
        [0, 32, 72, 24]
    );
    assert_eq!(
        [
            offset_of!(Table, prefix),
            offset_of!(Table, db),
            offset_of!(Table, kind)
        ],
        [0, 24, 32]
    );
    assert_eq!(
        [
            offset_of!(Writer, root),
            offset_of!(Writer, registration),
            offset_of!(Writer, liner),
            offset_of!(Writer, date),
            offset_of!(Writer, opened),
            offset_of!(Writer, hour),
            offset_of!(Writer, flush)
        ],
        [0, 24, 72, 152, 156, 168, 170]
    );
    let dir = std::env::args().nth(1).expect("synthetic home path");
    assert_eq!(std::env::var("HOME").unwrap(), dir);
    assert!(std::path::Path::new(&dir).is_dir());
    let expected = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "NvTestnet".to_owned());
    black_box(drop::<BTreeMap<[u32; 4], [u32; 8]>> as fn(_));
    black_box(drop::<BTreeMap<[u32; 4], [u32; 5]>> as fn(_));
    black_box(drop::<BTreeMap<[u32; 4], [u32; 14]>> as fn(_));
    black_box(drop::<BTreeMap<[u32; 4], [u32; 4]>> as fn(_));
    let mut hub = Hub::fixture(&dir);
    assert_eq!(hub.home, dir);
    inspect::<8>(&hub, &dir);
    inspect::<5>(&hub, &dir);
    inspect::<14>(&hub, &dir);
    inspect::<4>(&hub, &dir);
    assert_eq!(STATIC_CONFIG.aws_name.as_str(), expected);
    failures::check(&mut hub);
    println!("profile {expected}");
}
fn inspect<const N: usize>(hub: &Hub, dir: &str) {
    for kind in black_box(DbKind::ALL) {
        let routed = black_box(route::<N> as fn(DbKind, &Hub) -> Route<N>)(kind, hub);
        assert_eq!(
            routed.pending.as_ref().map(BTreeMap::len),
            kind.is_core_l1_tier().then_some(0)
        );
        assert_eq!(routed.table.prefix, kind.prefix_bytes());
        assert_eq!(routed.table.kind, kind);
        let db = &routed.table.db;
        assert_eq!(db.shard() as u8, kind.shard_id());
        assert_eq!(Arc::strong_count(db), 2);
        let writer = kind.dhs_writer_name(STATIC_CONFIG.aws_name as u8);
        assert_eq!(routed.writer.is_some(), writer.is_some());
        if let Some(w) = routed.writer {
            let root = format!("{dir}/hl/data/{}", writer.unwrap());
            assert_eq!(w.root, root);
            assert_eq!(
                w.liner.path,
                format!(
                    "{root}/hourly/{}/{}",
                    w.date.format("%Y%m%d"),
                    w.hour.unwrap()
                )
            );
            assert!(!w.flush);
        }
    }
    assert!(hub.handles.values().all(|db| Arc::strong_count(db) == 1));
    println!("all 29 routes checked at {} bytes", 4 * (N + 4));
}

mod failures;
