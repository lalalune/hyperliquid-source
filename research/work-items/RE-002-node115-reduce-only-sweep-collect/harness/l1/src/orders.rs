#![forbid(unsafe_code)]
//! Order checks and the open-order scan of a state.

use std::hint::black_box;

use hl_i3908_p02a_one::fast::{find, FastMap};

pub type User = [u8; 20];

#[repr(C)]
pub struct Order {
    pub tag: u32,
    pub words: [u64; 25],
    pub pad: [u8; 2],
    pub is_buy: bool, // +0xd2
    pub rest: [u64; 7],
}

/// Boundary for `0x44895f0` (position of a user in one asset).
#[inline(never)]
pub fn position(accounts: &u64, user: User, asset: usize) -> i64 {
    black_box((user, accounts, asset));
    black_box(1)
}

pub struct Check<'a> {
    pub index: &'a FastMap<usize>,
    pub orders: &'a Vec<Order>,
    pub asset: &'a usize,
    pub accounts: &'a u64,
    pub user: &'a User,
    pub out: &'a mut Vec<u64>,
}

/// Target `0x59442e0` (225 B).
#[inline(never)]
pub fn check_59442e0(captured: &mut &mut Check<'_>, item: &u64) -> bool {
    let captured = &mut **captured;
    let item = *item;
    let Some(&index) = find(captured.index, &item) else { return false };
    let Some(order) = captured.orders.get(index).filter(|order| order.tag != 2) else { return false };
    let (asset, accounts) = (captured.asset, captured.accounts);
    let asset = *asset;
    let user = *captured.user;
    let is_buy = order.is_buy;
    let size = position(accounts, user, asset);
    if size == 0 || is_buy != (size > 0) {
        captured.out.push(item);
        return false;
    }
    true
}

/// 48-byte row made by the parallel scan.
pub type Row = [u64; 6];

/// State fields that the scan reads, at the two sets of offsets seen in the target.
#[repr(C)]
pub struct Scan<const A: usize, const B: usize> {
    pub pad0: [u64; 206], // +0x000
    pub shared: [u64; A], // +0x670
    pub book: [u64; 53],  // +0x7c0 or +0x1330
    pub rows: Vec<u64>,   // +0x968 or +0x14d8
    pub pad1: [u64; B],
    pub other: [u8; 2],
    pub flag: bool,
}

pub struct Context<'a, const A: usize> {
    pub shared: &'a [u64; A],
    pub book: &'a [u64; 53],
    pub flag: &'a bool,
}

pub struct Items<'a, const A: usize> {
    pub rows: &'a [u64],
    pub context: &'a Context<'a, A>,
}

/// Boundary for `0x5b335f0` and `0x5b339a0` (parallel collect).
#[inline(never)]
fn gather<const A: usize>(items: Items<'_, A>) -> Vec<Row> {
    black_box(items.rows);
    black_box(items.context.flag);
    black_box(items.context.shared);
    black_box(items.context.book);
    black_box(Vec::new())
}

pub struct Sorted(pub [u64; 4]);

/// Boundary for `0x4dbf360` (sorted small map).
#[inline(never)]
fn settle(rows: Vec<Row>) -> Sorted {
    black_box(rows);
    Sorted(black_box([0; 4]))
}

/// Targets `0x54a8780` and `0x54a8800` (117 B each).
#[inline(never)]
fn scan_54a8780<const A: usize, const B: usize>(state: &Scan<A, B>) -> Sorted {
    let context = Context { shared: &state.shared, book: &state.book, flag: &{ state.flag } };
    settle(gather(Items { rows: &state.rows, context: &context }))
}

#[inline(never)]
pub fn anchor() {
    black_box(check_59442e0 as fn(&mut &mut Check<'_>, &u64) -> bool);
    black_box(scan_54a8780 as fn(&Scan<42, 67>) -> Sorted);
    black_box(scan_54a8780 as fn(&Scan<408, 67>) -> Sorted);
}
