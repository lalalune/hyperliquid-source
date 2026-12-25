#![forbid(unsafe_code)]
#![allow(dead_code)]
// Offline #115 layout witnesses. Never execute the linked projection.
use db_router::{Hub, Writer};
use node115_db::{db_hub::DbKind, rocks_db::PersistentShardKvStore};
use std::{collections::BTreeMap, hint::black_box, marker::PhantomData, ptr::drop_in_place, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Table<K, L, V> {
    prefix: Vec<u8>,
    db: Arc<PersistentShardKvStore>,
    kind: DbKind,
    typed: PhantomData<(K, L, V)>,
}
enum Rows<L, V> {
    Empty(PhantomData<V>),
    First(L),
    Span { first: L, last: L, rows: u64 },
}
type Tree<K, L, V> = BTreeMap<K, Rows<L, V>>;
enum Output {
    Disabled,
    Daily(Writer),
    Pending,
}
struct Route<K, L, V> {
    table: Table<K, L, V>,
    writer: Output,
    pending: Option<Tree<K, L, V>>,
}

#[inline(never)]
fn route<K, L, V>(kind: DbKind, hub: &Hub) -> Route<K, L, V> {
    let h = &hub.handles;
    let shard = kind.shard();
    shard_router::force_build_mode();
    let pending = if kind.is_core_l1_tier() {
        Some(BTreeMap::new())
    } else {
        None
    };
    Route {
        table: Table {
            prefix: shard_router::prefix(kind),
            db: h[&shard].clone(),
            kind,
            typed: PhantomData,
        },
        writer: if db_router::profile::writers_disabled() || !kind.has_dhs_writer() {
            Output::Disabled
        } else {
            Output::Daily(Writer::daily(&format!("dhs/{kind:?}")).hourly())
        },
        pending,
    }
}

type Hash = [u8; 32];
struct Place { block_number: u64, index: u64 }
struct Block { parts: Vec<Place>, name: String, pad: Vec<u64>, height: u64 }
struct Account;
struct Contract;
struct Storage;
type Address = [u8; 20];
type Slot = (Address, [u64; 4]);

type Blocks = Route<(), u64, Block>;
struct Index {
    receipts: Writer,
    txs: Route<Hash, (), Place>,
    numbers: Route<Hash, (), u64>,
    blocks: Blocks,
}

#[inline(never)]
fn index(hub: &Hub, blocks: Blocks) -> Index {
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

// Each ordinary data item labels three monomorphs independently of the
// constructor. Inspect RELATIVE addends in the linked ELF and RELA in ET_REL.
#[repr(C)]
struct Roots<K, L, V> {
    open: fn(DbKind, &Hub) -> Route<K, L, V>,
    release: unsafe fn(*mut Route<K, L, V>),
    tree: unsafe fn(*mut Tree<K, L, V>),
}
const fn roots<K, L, V>() -> Roots<K, L, V> {
    Roots { open: route, release: drop_in_place, tree: drop_in_place }
}
static TXS: Roots<Hash, (), Place> = roots();
static NUMBERS: Roots<Hash, (), u64> = roots();
static BLOCKS: Roots<(), u64, Block> = roots();
static ACCOUNTS: Roots<Address, (), Account> = roots();
static CONTRACTS: Roots<Hash, (), Contract> = roots();
static STORAGE: Roots<Slot, (), Storage> = roots();
static GROUP: fn(&Hub, Blocks) -> Index = index;

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<(Hash, Rows<(), Place>)>() == 48);
    assert!(size_of::<((), Rows<u64, Block>)>() == 32);
    assert!(size_of::<Address>() + size_of::<Rows<(), Place>>() == 36);
    assert!(size_of::<Slot>() + size_of::<Rows<(), Place>>() == 72);
    assert!(size_of::<Blocks>() == 248);
    assert!(size_of::<Index>() == 920);
    assert!(offset_of!(Blocks, table) == 32);
    assert!(offset_of!(Blocks, writer) == 72);
    assert!(offset_of!(Index, txs) == 0);
    assert!(offset_of!(Index, numbers) == 248);
    assert!(offset_of!(Index, blocks) == 496);
    assert!(offset_of!(Index, receipts) == 744);
};

fn main() {
    black_box(&TXS);
    black_box(&NUMBERS);
    black_box(&BLOCKS);
    black_box(&ACCOUNTS);
    black_box(&CONTRACTS);
    black_box(&STORAGE);
    black_box(&GROUP);
    black_box(drop_in_place::<Writer> as *const ());
}
