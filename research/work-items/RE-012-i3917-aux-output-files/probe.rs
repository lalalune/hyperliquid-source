//! Open the auxiliary output files selected on the command line.
//! Clean-room source for node 115 `0x51cf360..0x51d0f70` (`node/src/aux.rs`).
//! Row types and the functions that call `may_unwind` are stand-ins; only their call shape is used.
#![allow(dead_code)]
use base_files::{DailyLiner, FLUSH, Hub, liner_hourly, liner_new, replica_bucket};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// How the records of a file are grouped.
#[derive(Clone, Copy)]
pub enum Kind {
    Plain,
    ByBlock,
    Streaming,
}

pub enum Mode<T> {
    Plain,
    ByBlock(Vec<T>),
    Streaming,
}
#[repr(C)]
pub struct Writer<T> {
    liner: DailyLiner,
    mode: Mode<T>,
}

unsafe extern "Rust" {
    safe fn may_unwind();
}
/// A stand-in whose drop may unwind.
pub struct Noisy(String);
impl Drop for Noisy {
    #[inline(never)]
    fn drop(&mut self) {
        may_unwind()
    }
}
pub struct Loud<const N: usize, const W: usize>(Vec<Row<N, W>>, Noisy, [u64; W]);
pub struct Row<const N: usize, const W: usize>([String; N], [u64; W]);
pub struct Rows<const N: usize, const W: usize>(Vec<Row<N, W>>, [u64; W]);
type Trade = Row<1, 2>;
type Fill = Row<3, 31>;
type Diff = Row<2, 4>;
type Twap = Rows<1, 18>;
type Order = Loud<2, 5>;
type Misc = Loud<1, 28>;
type Hip3 = Loud<2, 22>;
type Action = Loud<3, 10>;

#[repr(C)]
pub struct Writers {
    trades: Option<Writer<Trade>>,
    fills: Option<Writer<Fill>>,
    diffs: Option<Writer<Diff>>,
    twaps: Option<Writer<Twap>>,
    orders: Option<Writer<Order>>,
    misc: Option<Writer<Misc>>,
    hip3: Option<Writer<Hip3>>,
    actions: Option<Writer<Action>>,
}
pub enum L1Map<K, V> {
    Map(BTreeMap<K, V>),
    List(VecDeque<(K, V)>),
}
impl<K, V> L1Map<K, V> {
    fn new() -> Self {
        L1Map::List(VecDeque::new())
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Time(std::num::NonZeroI32, u32, u32);
#[repr(C)]
pub struct Sampler<V> {
    rows: L1Map<u64, V>,
    every: f64,
    last: Option<Time>,
}
impl<V> Sampler<V> {
    fn new(every: f64) -> Self {
        Sampler { rows: L1Map::new(), every, last: None }
    }
}
pub struct States {
    rows: L1Map<u64, [String; 5]>,
    user: String,
    liner: DailyLiner,
    on: bool,
}
#[repr(C)]
pub struct Table {
    name: u64,
    hub: String,
    w: [u64; 27],
}
#[repr(C)]
pub struct Tables {
    kind: Tag,
    w: [u64; 30],
    a: Table,
    b: Table,
    liner: DailyLiner,
}
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Tag {
    A,
    B,
}
pub enum Evm {
    Rpc(Tables),
    File(DailyLiner),
}

/// The compiler places these fields at the target offsets; see the assertions below.
pub struct Output {
    writers: Writers,
    evm: Evm,
    pending: Vec<[String; 2]>,
    a: Option<Sampler<[String; 9]>>,
    b: Option<Sampler<[String; 10]>>,
    states: Option<States>,
    block: Option<(u64, Time)>,
    replica: bool,
}
pub struct Options {
    sampled: bool,
    trades: bool,
    fills: bool,
    diffs: bool,
    orders: bool,
    misc: bool,
    hip3: bool,
    states_user: Option<String>,
    actions: bool,
    unbuffered: bool,
    by_block: bool,
    streaming: bool,
    rpc: bool,
}

pub struct HubConfig {
    root: Option<String>,
}
#[inline(never)]
fn hub_dir(c: HubConfig) -> String {
    may_unwind();
    black_box(c);
    black_box(String::new())
}
#[inline(never)]
fn open_hub(dir: String, flag: bool) -> Arc<Hub> {
    may_unwind();
    black_box((dir, flag));
    black_box(Arc::new(Hub(None, [0; 3])))
}
#[inline(never)]
fn table(column: u32, hub: &Hub) -> Table {
    may_unwind();
    black_box((column, hub));
    unsafe { black_box(std::mem::MaybeUninit::uninit()).assume_init() }
}
#[inline(never)]
fn tables(hub: &Hub, last: Table) -> Tables {
    may_unwind();
    black_box((hub, last));
    unsafe { black_box(std::mem::MaybeUninit::uninit()).assume_init() }
}

fn default_hub() -> Arc<Hub> {
    let config = HubConfig { root: None };
    open_hub(hub_dir(config), false)
}

fn file(name: &str) -> DailyLiner {
    let mut liner = liner_hourly(liner_new(name));
    liner.flush = true;
    liner
}
impl Kind {
    fn new(by_block: bool, streaming: bool) -> Self {
        match (by_block, streaming) {
            (false, false) => Kind::Plain,
            (true, false) => Kind::ByBlock,
            (false, true) => Kind::Streaming,
            (true, true) => panic!("cannot set both batch_by_block and stream_with_block_info"),
        }
    }
}
impl<T> Writer<T> {
    fn new(name: &str, kind: Kind) -> Self {
        let (mode, name) = match kind {
            Kind::Plain => (Mode::Plain, name.to_string()),
            Kind::ByBlock => (Mode::ByBlock(Vec::new()), format!("{}_by_block", name)),
            Kind::Streaming => (Mode::Streaming, format!("{}_streaming", name)),
        };
        Writer { liner: file(&name), mode }
    }
}

#[inline(never)]
pub fn open(options: Options) -> Output {
    let Options {
        sampled,
        trades,
        fills,
        diffs,
        orders,
        misc,
        hip3,
        states_user,
        actions,
        unbuffered,
        by_block,
        streaming,
        rpc,
    } = options;
    if unbuffered {
        FLUSH.store(true, Ordering::Relaxed);
    }
    let kind = Kind::new(by_block, streaming);
    let trades = if trades { Some(Writer::new("node_trades", kind)) } else { None };
    let twap = fills;
    let fills = if fills { Some(Writer::new("node_fills", kind)) } else { None };
    let twaps = if twap { Some(Writer::new("node_twap_statuses", kind)) } else { None };
    let diffs = if diffs { Some(Writer::new("node_raw_book_diffs", kind)) } else { None };
    let orders = if orders { Some(Writer::new("node_order_statuses", kind)) } else { None };
    let misc = if misc { Some(Writer::new("misc_events", kind)) } else { None };
    let hip3 = if hip3 { Some(Writer::new("hip3_oracle_updates", kind)) } else { None };
    let actions = if actions { Some(Writer::new("system_and_core_writer_actions", kind)) } else { None };
    let evm = if rpc {
        let hub = default_hub();
        Evm::Rpc(tables(&hub, table(23, &hub)))
    } else {
        let mut liner = liner_hourly(liner_new("evm_block_and_receipts"));
        liner.flush = true;
        Evm::File(liner)
    };
    Output {
        writers: Writers { trades, fills, diffs, twaps, orders, misc, hip3, actions },
        evm,
        pending: Vec::new(),
        a: if sampled { Some(Sampler::new(15.0)) } else { None },
        b: if sampled { Some(Sampler::new(15.0)) } else { None },
        states: states_user.map(|user| States {
            rows: L1Map::new(),
            liner: liner_hourly(liner_new("dex_user_clearinghouse_states")),
            user,
            on: true,
        }),
        block: None,
        replica: replica_bucket().is_some(),
    }
}
const _: () = {
    assert!(std::mem::offset_of!(Output, evm) == 0);
    assert!(std::mem::offset_of!(Output, pending) == 0x398);
    assert!(std::mem::offset_of!(Output, writers) == 0x3b0);
    assert!(std::mem::offset_of!(Output, states) == 0x9f0);
    assert!(std::mem::offset_of!(Output, a) == 0xae0);
    assert!(std::mem::offset_of!(Output, b) == 0xb18);
    assert!(std::mem::offset_of!(Output, block) == 0xb50);
};
fn main() {
    black_box(hub_dir as fn(HubConfig) -> String);
    black_box(open_hub as fn(String, bool) -> Arc<Hub>);
    black_box(table as fn(u32, &Hub) -> Table);
    black_box(tables as fn(&Hub, Table) -> Tables);
    black_box(open as fn(Options) -> Output);
    black_box(base_files::hub_drop as fn(Arc<Hub>));
}
