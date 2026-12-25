//! Sizes and owned parts of the eight event records. Plain words stand for fields without drop glue.
/// Defined in the binary; keeps the calls whose bodies are not modelled.
pub fn opaque(p: *const u8) {
    extern "Rust" { fn opaque(p: *const u8); }
    // SAFETY: never run.
    unsafe { opaque(p) }
}
/// The same thirty times over: a body long enough to stay a call, as in the node.
#[inline(always)]
pub fn long(p: *const u8) {
    macro_rules! each { ($($n:literal)*) => { { $( opaque(p.wrapping_add($n)); )* } } }
    each!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
}
pub type Hash = [u8; 32];
pub type Address = [u8; 20];
#[derive(Debug, Clone, Copy)] pub struct Time([u32; 3]);
#[derive(Debug)] #[repr(C)] pub struct Trade { pub sides: [perp::Row; 2], pub coin: String, pub px: f64, pub sz: f64, pub hash: Hash, pub time: Time, pub a: bool, pub b: bool, pub way: u8 }
#[derive(Debug)] #[repr(C)] pub struct FillBody { pub twap: Option<u64>, pub closed: Option<f64>, coin: String, dir: String, extra: String, m: [u64; 18], pub fee: f64, n: [u8; 19], pub builder: Option<Address> }
const _: () = assert!(std::mem::size_of::<FillBody>() == 0x128 && std::mem::offset_of!(FillBody, fee) == 0xf8 && std::mem::offset_of!(FillBody, builder) == 0x113);
#[derive(Debug)] #[repr(C)] pub struct Fill(pub Address, pub FillBody);
#[derive(Debug)] pub struct BookDiff { pub user: Address, pub oid: u64, pub coin: String, pub way: u8, pub px: f64, pub level: Level }
const _: () = { use std::mem::offset_of as o; assert!(o!(BookDiff, level) == 0 && o!(BookDiff, coin) == 0x18 && o!(BookDiff, oid) == 0x30 && o!(BookDiff, px) == 0x38 && o!(BookDiff, user) == 0x40 && o!(BookDiff, way) == 0x54) };
#[derive(Debug)] pub enum Level { New(Option<u64>, f64), Update(f64, f64), Remove }
#[derive(Debug)] pub enum TwapStatus { Activated, Terminated, Finished, Error(String), WaitingForTrigger, Stopped }
#[derive(Debug)] #[repr(C)] pub struct TwapState { head: [u64; 2], coin: String, body: [u64; 10] }
#[derive(Debug)] pub struct Twap { pub time: Time, pub state: TwapState, pub status: TwapStatus, pub twap_id: u64 }
/// What the caller hands over; the same four fields.
pub struct TwapChange { pub time: Time, pub state: TwapState, pub status: TwapStatus, pub twap_id: u64 }
/// The order nests its child orders; the strings are the owned parts seen in its drop glue (0x5b1e430).
#[derive(Debug)] pub struct Order { coin: String, kind: String, children: Vec<Order>, tif: Option<String>, rest: [u64; 9] }
#[derive(Debug)] pub struct Builder { list: Option<Vec<Hash>>, words: [u64; 4] }
#[derive(Debug)] pub struct OrderStatus { pub time: Time, pub user: Address, pub hash: Option<Hash>, pub builder: Builder, pub status: Status, pub order: Order }
#[derive(Debug)] #[repr(u8)] pub enum Status { Open, Filled, Canceled, Other }
/// An order change: one that waits for its hash, one that is complete, and the end of a batch.
pub enum OrderChange {
    Pending { order: Order, time: Time, user: Address, builder: Builder, status: Status },
    Done { order: Order, time: Time, user: Address, hash: Option<Hash>, builder: Builder, status: Status },
    Flush,
}
const _: () = assert!(std::mem::offset_of!(OrderStatus, order) == 0 && std::mem::offset_of!(OrderStatus, builder) == 0xa8);
/// The drop glue of the last three is out of line (0x5b1be90, 0x5b1eb10, 0x5b1d0f0). Their contents are stand-ins.
#[derive(Debug)] pub enum Delta { Plain([u64; 6]), Text(String, u64), Names(Vec<String>, String), Both(Vec<Hash>, Vec<Vec<String>>), Last(String, String, String) }
#[derive(Debug)] pub enum Rewards { List(Vec<Hash>, u64), Map(std::collections::BTreeMap<Address, u64>) }
#[derive(Debug)] pub enum Event {
    CDeposit { user: Address, amount: u64 },
    Delegation { user: Address, validator: Address, amount: u64, is_undelegate: bool },
    CWithdrawal { user: Address, amount: u64, is_finalized: bool },
    LedgerUpdate { users: Vec<Address>, delta: Delta },
    ValidatorRewards(Rewards),
    Funding { deltas: Vec<(String, [u64; 6])> },
    GossipPriorityAuctionRestart { slot_id: u64, previous_winner: Option<Address>, end_gas: Option<u64> },
    CreateSubAccount { user: Address, sub_account: Address, name: String },
}
const EVENT: usize = std::mem::size_of::<Event>() / 8;
#[derive(Debug)] #[repr(C)] pub struct MiscEvent { inner: Event, rest: [u64; 31 - EVENT] }
/// Three price inputs, the prices that came out and the class of the update. Names from RE-012-i3927-block-event-lines.
#[derive(Debug)] pub struct OracleUpdate { pub update_class: u8, pub mark_px_inputs: Prices, pub spot_px_inputs: Prices, pub external_perp_px_inputs: Prices, pub oracle_pxs: OraclePrices }
const _: () = { use std::mem::offset_of as o; assert!(o!(OracleUpdate, mark_px_inputs) == 0 && o!(OracleUpdate, spot_px_inputs) == 0x20 && o!(OracleUpdate, external_perp_px_inputs) == 0x40 && o!(OracleUpdate, oracle_pxs) == 0x60 && o!(OracleUpdate, update_class) == 0xc0) };
pub type Prices = l1_map::L1Map<String, f64>;
#[derive(Debug)] #[repr(C)] pub struct OraclePrices { mark: Prices, oracle: Prices, external: Prices }
const DELTA: usize = std::mem::size_of::<Delta>() / 8;
#[derive(Debug)] #[repr(C)] pub struct SystemAction { delta: Delta, order: Order, more: Vec<Delta>, orders: Vec<Order>, rest: [u64; 11 - DELTA] }
/// Upstream users of the vectors, so that their growth paths are shared with the recorder crate.
pub fn lists(a: &mut Vec<Trade>, b: &mut Vec<Fill>, c: &mut Vec<BookDiff>, d: &mut Vec<Twap>, e: &mut Vec<OrderStatus>, f: &mut Vec<MiscEvent>, g: &mut Vec<OracleUpdate>, h: &mut Vec<SystemAction>) {
    fn one<T>(v: &mut Vec<T>) { if let Some(x) = v.pop() { v.push(x) } }
    one(a); one(b); one(c); one(d); one(e); one(f); one(g); one(h);
}

pub mod l1_map;
pub mod oracle;
pub mod perp;
pub mod spot;
pub mod book {
    use super::{Address, Hash, OrderChange, Time, TwapChange};
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::mem::ManuallyDrop;
    pub type Rows = Vec<Hash>;
    #[repr(u64)] pub enum Kind { A, B }
    #[repr(C)] pub struct Slot(Kind, [u64; 4], Option<Rows>);
    /// One side of a match. The list is released before the one inside the optional part.
    #[repr(C)] pub struct Side { pub start: Option<u64>, pub twap: Option<u64>, w: [u64; 2], slot: ManuallyDrop<Option<Slot>>, x: [u64; 9], list: ManuallyDrop<Option<Rows>>, y: [u64; 4], pub id: u64, pub user: Address, pub key: [u8; 17] }
    impl Drop for Side {
        #[inline(always)]
        fn drop(&mut self) {
            // SAFETY: both fields are initialized and released once, here.
            unsafe { ManuallyDrop::drop(&mut self.list); ManuallyDrop::drop(&mut self.slot) }
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq)] #[repr(u8)] pub enum Way { B, A }
    /// A match with its two sides: 632 bytes.
    #[repr(C)] pub struct Match { pub sides: [Side; 2], pub asset: u64, pub px: u64, pub sz: u64, pub w: [u64; 2], pub time: Time, pub way: Way }
    #[repr(C)] pub struct SideW { pub start: Option<[u64; 2]>, pub twap: Option<u64>, w: [u64; 2], slot: ManuallyDrop<Option<Slot>>, x: [u64; 9], list: ManuallyDrop<Option<Rows>>, y: [u64; 4], pub id: u64, pub user: Address, pub key: [u8; 17] }
    impl Drop for SideW { #[inline(always)] fn drop(&mut self) { unsafe { ManuallyDrop::drop(&mut self.list); ManuallyDrop::drop(&mut self.slot) } } }
    #[repr(C)] pub struct Wide { pub sides: [SideW; 2], pub asset: u64, pub px: u64, pub sz: u64, pub w: [u64; 2], pub time: Time, pub way: Way }
    const _: () = assert!(size_of::<SideW>() == 296 && size_of::<Wide>() == 648 && size_of::<Event7<Wide>>() == 712);
    impl Match { #[inline] pub fn side(&self, way: Way) -> &Side { match way { Way::B => &self.sides[0], Way::A => &self.sides[1] } } }
    impl Wide { #[inline] pub fn side(&self, way: Way) -> &SideW { match way { Way::B => &self.sides[0], Way::A => &self.sides[1] } } }
    #[repr(C)] pub struct Done<E> { pub m: E, pub w: [u64; 3], pub a: bool, pub b: bool, pub way: Way, pub hash: Option<Hash> }
    pub enum Level { New(Option<u64>, u64), Update(u64, u64), Remove }
    #[repr(C)] pub struct Item([u8; 20], Vec<u64>);
    pub enum Store { Map(BTreeMap<[u8; 20], Vec<u64>>), Queue(VecDeque<Item>) }
    #[repr(C)] pub struct Question(String, String, u64, BTreeSet<u64>, BTreeSet<u64>);
    #[repr(C)] pub struct Details(String, u64, String, u64, String, String, [u64; 5]);
    pub enum Outcome { Created(Details), Other(u64), Question(Question, u64), Last(u64) }
    pub enum Event7<E> { Diff { level: Level, px: u64, asset: u64, oid: u64, user: Address, way: Way }, Order(OrderChange), Twap(TwapChange), Many(Vec<E>), One(E), Outcome(Outcome), Done(Done<E>), Store(Store) }
    pub enum Event8<E> { Diff { level: Level, px: u64, asset: u64, oid: u64, user: Address, way: Way }, Order(OrderChange), Twap(TwapChange), Many(Vec<E>), One(E), Outcome(Outcome), Another(E), Done(Done<E>), Store(Store) }
    pub type Perp = Match; pub type Spot = Wide;
    const _: () = assert!(size_of::<Side>() == 288 && size_of::<Match>() == 632 && size_of::<Done<Match>>() == 696 && size_of::<Event7<Match>>() == 696);
    const _: () = assert!(std::mem::offset_of!(Done<Match>, way) == 0x292 && std::mem::offset_of!(Done<Match>, hash) == 0x293 && std::mem::offset_of!(Match, way) == 0x274);
    #[repr(C)] pub struct Dex([u64; 162]);
    pub struct Dexes(pub Vec<Dex>);
    #[repr(C)] pub struct Users(u64);
    /// Stand-in for the node's error enum: 112 bytes, alignment 16, a u16 tag and its own drop glue (0x44e0810).
    #[derive(Debug)] #[repr(u16)] #[allow(dead_code)]
    pub enum Failure {
        A(String), B(String, String), C(Vec<String>), D(Box<Failure>), E(String, String, String), F(Vec<u64>, String), G(Vec<Vec<u8>>),
        H(u128, u128, u128, String, String), I(Box<String>, String), J(Option<String>, Vec<Hash>), K(u64, String), L(u64, Vec<String>),
        M(u64, u64, String), N(String, u64, String), O(u64, String, Vec<String>), NoDex = 0x156,
    }
    const _: () = assert!(size_of::<Failure>() == 112 && align_of::<Failure>() == 16);
    impl Dexes { pub fn of(&self, asset: u64) -> &Dex { self.0.get((asset / 10_000) as usize).ok_or(Failure::NoDex).unwrap() } }
    #[repr(C)] pub struct RawFill { pub w: [u64; 2], pub closed: Option<f64>, pub coin: String, pub dir: String, pub extra: Option<String>, pub m: [u64; 14], pub fee: f64, pub n: [u8; 19], pub builder: Option<Address>, pub z: [u64; 3] }
    const _: () = assert!(size_of::<RawFill>() == 0x120);
}
pub use book::Event7 as BookEvent;
