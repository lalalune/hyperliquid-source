//! 0x23fd480: cancels every order in one status. MIT.
use crate::rmap::L1Map;
pub type User = [u8; 20];
/// Rows with holes.
pub struct Slab<T> { pub entries: Vec<Option<T>>, pub free: [usize; 2] }
pub struct Iter<'a, T> { entries: std::iter::Enumerate<std::slice::Iter<'a, Option<T>>> }
impl<T> Slab<T> { pub fn iter(&self) -> Iter<'_, T> { Iter { entries: self.entries.iter().enumerate() } } }
impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (usize, &'a T);
    fn next(&mut self) -> Option<(usize, &'a T)> {
        for (key, entry) in &mut self.entries { if let Some(v) = entry { return Some((key, v)) } }
        None
    }
}
#[repr(u32)]
#[derive(Clone, Copy, PartialEq)]
pub enum Tag { A, B }
/// Order that waits for its trigger.
#[repr(C)]
pub struct Waiting { pub tag: Tag, a: [u32; 25], pub status: u32, b: [u32; 33], pub id: u64, pub user: User }
#[repr(C)]
pub struct Child { pub kind: u64, a: [u64; 8], pub s0: u32, s0b: u32, pub s1: u32, s1b: u32, b: [u64; 16] }
impl Child { #[inline] pub fn status(&self) -> u32 { if self.kind == 2 { self.s1 } else { self.s0 } } }
#[repr(C)]
pub struct Account { a: [u64; 4], pub orders: L1Map<u64, Child>, b: [u64; 3] }
#[repr(C)]
pub struct Exchange { a: [u64; 16], pub waiting: Slab<Waiting>, b: [u64; 8], pub accounts: L1Map<User, Account> }
pub enum Kind { Text(String), One, Two, Three, Four }
pub enum Event { A([u64; 86]), B(String), C(Box<dyn std::any::Any>), Swept(Kind), D(Vec<u8>) }
pub struct Ctx(pub [u64; 9]);
const _: () = { assert!(size_of::<Option<Waiting>>() == 0x110 && size_of::<Account>() == 88 && size_of::<(u64, Child)>() == 0xe0 && size_of::<Event>() == 0x2b8);
    assert!(std::mem::offset_of!(Exchange, accounts) == 0xe8 && std::mem::offset_of!(Waiting, id) == 0xf0 && std::mem::offset_of!(Waiting, status) == 0x68 && std::mem::offset_of!(Child, s0) == 0x48) };
#[inline(never)]
pub fn cancel(x: &mut Exchange, id: u64, user: User, c: &Ctx, events: &mut Vec<Event>, why: u8) {
    x.b[(id % 8) as usize] += user[why as usize] as u64 ^ c.0[(why % 9) as usize];
    if x.b[0] == 7 { events.push(Event::D(user.to_vec())) }
    if let Some(a) = x.accounts.iter().find(|(u, _)| **u == user) { let n = a.1.orders.iter().count() as u64; x.b[1] = n }
}
#[inline(never)]
pub fn user_gone(x: &mut Exchange, user: User, c: &Ctx, events: &mut Vec<Event>) { cancel(x, 5, user, c, events, 1); cancel(x, 6, user, c, events, 0) }
#[inline(never)]
pub fn sweep(x: &mut Exchange, c: &Ctx, events: &mut Vec<Event>) {
    let mut ids: Vec<(User, u64)> = Vec::new();
    for (user, account) in x.accounts.iter() {
        let user = *user;
        ids.extend(account.orders.iter().filter_map(|(id, order)| (order.status() == 10).then(|| (user, *id))));
    }
    ids.extend(x.waiting.iter().filter_map(|(_, order)| (order.status == 10).then(|| { let id = order.id; (order.user, id) })));
    for (user, id) in ids { cancel(x, id, user, c, events, 2) }
    events.push(Event::Swept(Kind::Three));
}
