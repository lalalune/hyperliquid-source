//! Sizes and owned parts of the eight event records. Plain words stand for fields without drop glue.
pub type Hash = [u8; 32];
pub type Address = [u8; 20];
#[derive(Debug)] pub struct Time([u32; 3]);
#[derive(Debug)] #[repr(C)] pub struct Side { twap_id: Option<u64>, rest: [u64; 7] }
#[derive(Debug)] #[repr(C)] pub struct Trade { sides: [Side; 2], coin: String, tail: [u64; 8] }
#[derive(Debug)] #[repr(C)] pub struct FillBody { head: [u64; 4], coin: String, dir: String, extra: String, tail: [u64; 24] }
#[derive(Debug)] #[repr(C)] pub struct Fill(pub Address, pub FillBody);
#[derive(Debug)] #[repr(C)] pub struct BookDiff { head: [u64; 3], coin: String, tail: [u64; 5] }
#[derive(Debug)] pub enum TwapStatus { Activated, Terminated, Finished, Error(String), WaitingForTrigger, Stopped }
#[derive(Debug)] #[repr(C)] pub struct TwapState { head: [u64; 2], coin: String, body: [u64; 10] }
#[derive(Debug)] pub struct Twap { pub time: Time, pub state: TwapState, pub status: TwapStatus, pub twap_id: u64 }
/// What the caller hands over; the same four fields.
pub struct TwapChange { pub time: Time, pub status: TwapStatus, pub state: TwapState, pub twap_id: u64 }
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
#[derive(Debug)] #[repr(C)] pub struct OracleUpdate { a: Vec<(String, u64)>, b: Vec<(String, u64)>, c: Vec<Vec<(String, u64)>>, d: Delta, rest: [u64; 16 - DELTA] }
const DELTA: usize = std::mem::size_of::<Delta>() / 8;
#[derive(Debug)] #[repr(C)] pub struct SystemAction { delta: Delta, order: Order, more: Vec<Delta>, orders: Vec<Order>, rest: [u64; 11 - DELTA] }
/// Upstream users of the vectors, so that their growth paths are shared with the recorder crate.
pub fn lists(a: &mut Vec<Trade>, b: &mut Vec<Fill>, c: &mut Vec<BookDiff>, d: &mut Vec<Twap>, e: &mut Vec<OrderStatus>, f: &mut Vec<MiscEvent>, g: &mut Vec<OracleUpdate>, h: &mut Vec<SystemAction>) {
    fn one<T>(v: &mut Vec<T>) { if let Some(x) = v.pop() { v.push(x) } }
    one(a); one(b); one(c); one(d); one(e); one(f); one(g); one(h);
}

/// Events a block hands to its recorders: the two order events and two stand-ins.
pub enum BookEvent { Twap(TwapChange), Order(OrderChange), Names(Vec<String>), Text(String) }
