//! 0x23fcd50: places a trigger order. MIT.
use crate::{callee::{cap, count, hash, row}, rmap::L1Map};
pub type User = [u8; 20];
#[derive(Clone, Copy)]
pub struct Time { pub day: std::num::NonZeroI32, pub secs: u32, pub frac: u32 }
/// Order, the part that both kinds share.
#[repr(C)]
pub struct Common { pub first: Option<u64>, pub a: [u64; 4], pub children: Vec<u64>, pub s: [u64; 2], pub rows: Option<Vec<[u64; 4]>>, pub b: [u64; 6], pub flag: bool, pub c: [u64; 5] }
#[repr(C)]
pub struct Order { pub common: Common, pub extra: u64 }
pub enum Child { Trigger(Order), Other(Common) }
#[repr(C)]
#[derive(Default)]
pub struct Account { pub a: [u64; 4], pub orders: L1Map<u64, Child>, pub b: [u64; 3] }
#[repr(C)]
pub struct Exchange { pub a: [u64; 29], pub accounts: L1Map<User, Account>, pub z: u64, pub asset: u64 }
#[repr(C)]
pub struct Large { pub counts: L1Map<User, u64>, pub z: u64, pub max: u64, pub total: u64 }
#[repr(C)]
pub struct Dex { pub a: [u64; 162] }
#[repr(C)]
pub struct L1 {
    pub index: Option<u64>, pub a: [u64; 3], pub height: u64, pub b: u64, pub next_id: u64, pub c: [u64; 4], pub time: Time, pub t: u32, pub d: [u64; 234],
    pub dexs: crate::dex_registry::clearinghouses::Dexes, pub e: [u64; 72], pub counts: L1Map<User, [u64; 3]>, pub large: Large, pub f: [u64; 37], pub g: [u8; 2], pub chain: u8,
}
#[derive(Debug)]
pub enum CapError { B([u64; 3]), M0, M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15, M16, M17, M18, M19, M20, M21, M22, M23, M24, M25, A(String, u64) }
pub enum Ask { None, Asset([u64; 3]), Perp(User, bool) }
pub struct Response { pub id: u64 }
include!("codes.rs");
pub struct Row { pub coin: String, pub a: [u64; 6], pub b: String, pub v: Vec<Row>, pub c: String, pub d: [u64; 3] }
pub enum Status { A([u64; 4], String), Open, M1, M2 }
/// The hash is wrapped, and `user` is declared before `time`; both decide the order of the stores.
pub struct Update { pub row: Row, pub user: User, pub time: Time, pub status: Status, pub hash: Option<[u8; 32]>, pub other: bool }
pub enum Kind { Order(Update), One, Two, Three, Four }
pub enum Event { A([u64; 86]), B(String), C(Box<dyn std::any::Any>), Swept(Kind), D(Vec<u8>), E(Vec<String>, Vec<Row>), F(String, Vec<Kind>, String), G(Box<Row>, Option<String>), H(Vec<Vec<String>>) }
const _: () = { use std::mem::offset_of as o;
    assert!(size_of::<Order>() == 0xd8 && size_of::<Common>() == 0xd0 && o!(Common, children) == 0x30 && o!(Common, rows) == 0x58 && o!(Common, flag) == 0xa0);
    assert!(size_of::<Child>() == 0xd8 && size_of::<Account>() == 88 && size_of::<Event>() == 0x2b8 && size_of::<Row>() == 0xa8);
    assert!(o!(Exchange, accounts) == 0xe8 && o!(Exchange, asset) == 0x110 && size_of::<Dex>() == 0x510);
    assert!(o!(L1, height) == 0x28 && o!(L1, next_id) == 0x38 && o!(L1, time) == 0x60 && o!(L1, dexs) == 0x7c0 && o!(L1, large) == 0xa38 && o!(L1, chain) == 0xb9a);
    assert!(o!(Large, max) == 0x28 && size_of::<CapError>() == 32 && size_of::<Error>() == 0x70 && align_of::<Error>() == 16) };
#[inline(never)]
pub fn place(x: &mut Exchange, asset: u64, order: Order, user: &User, l: &mut L1, events: &mut Vec<Event>) -> Result<Response, Error> {
    if x.asset != asset { return Err(Error::E103) }
    let large = &l.large;
    let full = large.total >= large.max;
    if large.counts.get(user).is_some_and(|n| *n >= 10) { return Err(Error::User) }
    if full { return Err(Error::Total) }
    let ask = Ask::Perp(*user, order.common.flag);
    let r = cap(l, ask);
    if let Err(e) = r { return Err(Error::Cap(asset::wire_asset(asset as usize), e)) }
    let time = l.time;
    let id = l.next_id;
    l.next_id = id.saturating_add(1);
    let dex = l.dexs.of(asset as usize);
    let row = row(asset, &order, id, dex);
    if let Some(old) = x.accounts.entry(*user).or_default().orders.insert(id, Child::Trigger(order)) { drop(old) }
    count(*user, 10, l);
    events.push(Event::Swept(Kind::Order(Update { row, user: *user, time, hash: Some(match l.index { Some(i) => hash(l.chain, l.height, i, 0), None => [0; 32] }), status: Status::Open, other: false })));
    events.push(Event::Swept(Kind::Three));
    Ok(Response { id })
}
