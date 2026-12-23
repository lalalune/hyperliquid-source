//! Display row of an order: only the call boundary and the drop shape are modelled, the body is a stand-in.
use crate::order::Order;
use crate::state::{Book, SpotMeta, Time, User};
use std::hint::black_box;

pub struct TriggerInfo { pub text: String, pub words: [u64; 4] }
/// Argument record of the renderer, in declaration order; rustc puts the field with the largest niche first.
pub struct Entry<'a> {
    pub time: Time,
    pub order: Order<usize>,
    pub user: User,
    pub spot_meta: &'a SpotMeta,
    pub oid: u64,
    pub trigger: Option<TriggerInfo>,
    pub children: Vec<u64>,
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
pub fn render(book: &Book, e: Entry) -> Row {
    black_box((book, &e));
    Row { coin: black_box(String::new()), side: black_box(String::new()), children: black_box(Vec::new()), order_type: black_box(String::new()), words: black_box([0; 9]) }
}
