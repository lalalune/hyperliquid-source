// MIT. The by-id callback uses the live slot owner and a copy for later probes.
#[path = "slots.rs"]
mod slots;
use indexmap::IndexMap;
use lookup::*;
use std::hash::BuildHasherDefault;
type Slots = IndexMap<u64, usize, BuildHasherDefault<slots::OrderId>>;
type Address = [u8; 20];

#[repr(C)]
struct Links {
    a: Option<u64>,
    b: Option<u64>,
    children: Vec<u64>,
}
#[repr(C)]
struct Order {
    prev: Option<usize>,
    next: Option<usize>,
    opaque: [u64; 2],
    links: Links,
    more: [u64; 18],
    owner: Address,
}
enum Entry {
    Live(Order),
    Free(usize),
}
#[repr(C)]
struct Book {
    by_id: Slots,
    tracker: [u64; 9],
    slab: Vec<Entry>,
    other: [u64; 10],
    users: L1Map<Address, State>,
}
const _: () = {
    assert!(size_of::<Slots>() == 0x38);
    assert!(size_of::<Entry>() == 0x110);
    assert!(size_of::<State>() == 0x58);
    assert!(std::mem::offset_of!(Book, users) == 0xe8);
    assert!(std::mem::offset_of!(Order, owner) == 0xf8);
};
impl Book {
    #[inline(always)]
    fn probe(&self, owner: Address, id: u64) {
        if self.by_id.get(&id).is_none() {
            if let Some(user) = self.users.get(&owner) {
                let _ = user.by_id.get(&id);
            }
        }
    }
    #[inline(always)]
    fn links(&self, owner: Address, l: &Links, live: &Order) {
        if let Some(id) = l.b {
            self.probe(live.owner, id);
        }
        if let Some(id) = l.a {
            self.probe(owner, id);
        }
        for &id in &l.children {
            self.probe(owner, id);
        }
    }
}
#[unsafe(no_mangle)]
fn check(closure: &&&Book, (_k, i): (&u64, &usize)) {
    let book = **closure;
    if let Some(Entry::Live(order)) = book.slab.get(*i) {
        book.links(order.owner, &order.links, order);
    }
}
