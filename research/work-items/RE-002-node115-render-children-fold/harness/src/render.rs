//! Display row of an order. Modelled: the argument record, the trigger record and the child rows, which render
//! calls itself for through Vec<Order>::into_iter().map(..).collect() (node 0x58e9e20 / 0x58ea8d0 -> from_iter
//! 0x5b304d0 / 0x5b30830 -> IntoIter::fold 0x58636e0 / 0x58662a0). The rest of the body is a stand-in.
use crate::order::Order;
use crate::state::{Book, SpotMeta, Time, User};
use std::hint::black_box;

#[derive(Clone)]
/// Optional trigger record of 0x38 bytes, cloned into every child entry. Declared in this order (the clone reads
/// user and word before it copies the vector); rustc lays the vector first for its niche.
pub struct TriggerInfo { pub user: [u8; 20], pub word: u64, pub legs: Vec<[u64; 4]> }
const _: [(); 0] = [(); std::mem::offset_of!(TriggerInfo, legs)];
const _: [(); 0x20] = [(); std::mem::offset_of!(TriggerInfo, user)];
/// Argument record of the renderer. The stores into it follow this declaration order (order, user, metadata, ID, time,
/// trigger, children); rustc places the fields at the offsets checked below.
pub struct Entry<'a> {
    pub order: Order<usize>,
    pub user: User,
    pub spot_meta: &'a SpotMeta,
    pub oid: u64,
    pub time: Time,
    pub trigger: Option<TriggerInfo>,
    pub children: Vec<Order<usize>>,
}
const _: [(); 0xc8] = [(); std::mem::size_of::<Entry>()];
const _: [(); 0] = [(); std::mem::offset_of!(Entry, order)];
const _: [(); 0x48] = [(); std::mem::offset_of!(Entry, children)];
const _: [(); 0x60] = [(); std::mem::offset_of!(Entry, trigger)];
const _: [(); 0x98] = [(); std::mem::offset_of!(Entry, spot_meta)];
const _: [(); 0xa0] = [(); std::mem::offset_of!(Entry, oid)];
const _: [(); 0xa8] = [(); std::mem::offset_of!(Entry, time)];
const _: [(); 0xb4] = [(); std::mem::offset_of!(Entry, user)];

/// Row of 0xa8 bytes: two strings, child rows and one more string own memory.
#[repr(C)]
pub struct Row { pub coin: String, pub side: String, pub children: Vec<Row>, pub order_type: String, pub words: [u64; 9] }
const _: [(); 0xa8] = [(); std::mem::size_of::<Row>()];

#[inline(never)]
pub fn render<K: Kind>(book: &Book, e: Entry) -> Row {
    let Entry { time, order, user, spot_meta, oid, trigger, children } = e;
    black_box((book, &order, &time, &user, spot_meta, oid, &trigger));
    let kids: Vec<Row> = children
        .into_iter()
        .map(|order| render::<K>(book, Entry { order, user, spot_meta, oid, time, trigger: trigger.clone(), children: Vec::new() }))
        .collect();
    Row { coin: black_box(String::new()), side: black_box(String::new()), children: kids, order_type: black_box(String::new()), words: black_box([0; 9]) }
}

/// The node has two instances of render with parallel callers; what separates them is unknown, a marker stands in.
pub trait Kind {}
pub struct First;
pub struct Second;
impl Kind for First {}
impl Kind for Second {}
