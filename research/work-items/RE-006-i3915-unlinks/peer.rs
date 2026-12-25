// RE-006, issue #3915. Native book projections and reciprocal peer links.
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use indexmap::IndexMap;
use l1_map::L1Map;
use std::cmp::Reverse;
use std::collections::{BTreeSet, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::mem::{offset_of, size_of};

type User = [u8; 20];

// Only u64 keys in this specialization. See RE-006-slot-map-4e37a10.
#[derive(Default)]
struct OidHash(u64);
impl Hasher for OidHash {
    fn write(&mut self, _: &[u8]) {
        unreachable!()
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v.wrapping_mul(0xf1357aea2e62a9c5);
    }
    fn finish(&self) -> u64 {
        self.0.rotate_left(20)
    }
}
type Slots = IndexMap<u64, usize, BuildHasherDefault<OidHash>>;
type Client = [u8; 16];
type Builder = (Vec<[u64; 4]>, u64, User);

#[repr(C)]
#[derive(Default)]
struct Core {
    lots: Option<u64>,
    parent: Option<u64>,
    peer: Option<u64>,
    children: Vec<u64>,
    kind: u64,
    data: u64,
    builder: Option<Builder>,
    price: u64,
    millis: u64,
    reduce: bool,
    client: Option<Client>,
    side: bool,
}

#[repr(C)]
struct Rest {
    prev: Option<usize>,
    next: Option<usize>,
    order: Core,
    priority: Option<u32>,
    size: u64,
    original: u64,
    oid: u64,
    user: User,
    position: bool,
    tif: u8,
}
type Slot = Result<Rest, usize>;

#[repr(C)]
struct TriggerPx {
    price: u64,
    mode: u8,
    stop: bool,
}
#[repr(C)]
struct Trail {
    absolute: u32,
    delta: u64,
    activation: u64,
    best: u64,
}
enum Trigger {
    Trailing(Core, Trail),
    Normal(Core, TriggerPx),
}
impl Trigger {
    #[inline(always)]
    fn core_mut(&mut self) -> &mut Core {
        match self {
            Self::Trailing(c, _) | Self::Normal(c, _) => c,
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct Orders {
    reduce: VecDeque<u64>,
    triggers: L1Map<u64, Trigger>,
    active: BTreeSet<usize>,
}
#[derive(Eq, PartialEq, Ord, PartialOrd, Copy, Clone)]
struct Priority(Reverse<u32>, u64);
#[repr(C)]
struct QueueEntry {
    oid: u64,
    priority: u32,
    gap: u32,
    clock: [u32; 3],
    tail: u32,
}
#[repr(C)]
#[derive(Default)]
struct Level {
    head: Option<usize>,
    tail: Option<usize>,
    cursor: Option<usize>,
    queue: VecDeque<QueueEntry>,
    priority: L1Map<Priority, usize>,
    total: u64,
    count: usize,
}

#[derive(Default)]
struct ByClient {
    by_client: IndexMap<Client, u64>,
    by_oid: IndexMap<u64, Client>,
}
#[repr(C)]
#[derive(Default)]
pub struct Book {
    slots: Slots,
    clients: IndexMap<User, ByClient>,
    orders: Vec<Slot>,
    count: usize,
    free: usize,
    halves: [L1Map<i64, Level>; 2],
    users: L1Map<User, Orders>,
    last: u64,
    asset: usize,
    total: u64,
}

const _: () = {
    assert!(size_of::<Core>() == 0xb8 && offset_of!(Core, price) == 0x90);
    assert!(size_of::<Slot>() == 0x110 && offset_of!(Rest, user) == 0xf8);
    assert!(size_of::<Trigger>() == 0xd8 && size_of::<Option<Trigger>>() == 0xd8);
    assert!(size_of::<Orders>() == 0x58 && size_of::<(User, Orders)>() == 0x70);
    assert!(size_of::<Level>() == 0x80 && offset_of!(Level, priority) == 0x50);
    assert!(size_of::<Book>() == 0x120 && offset_of!(Book, users) == 0xe8);
    assert!(offset_of!(Book, orders) == 0x80 && offset_of!(Book, clients) == 0x38);
};

#[inline(never)]
fn ring_index<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    ring.binary_search_by(|e| e.0.cmp(key))
}
#[inline(always)]
fn in_map<'a, K: Ord, V>(map: &'a mut L1Map<K, V>, key: &K) -> Option<&'a mut V> {
    match map {
        L1Map::Large(tree) => tree.get_mut(key),
        L1Map::Small(ring) => ring.get_mut(ring_index(ring, key).ok()?).map(|x| &mut x.1),
    }
}

mod ring_calls {
    use super::*;
    #[inline(never)]
    pub(super) fn owners(ring: &VecDeque<(User, Orders)>, key: &mut User) -> Result<usize, usize> {
        ring.binary_search_by(|e| e.0.cmp(key))
    }
}
#[inline(always)]
fn owner<'a>(map: &'a mut L1Map<User, Orders>, key: &mut User) -> Option<&'a mut Orders> {
    match map {
        L1Map::Large(t) => t.get_mut(key),
        L1Map::Small(r) => r
            .get_mut(ring_calls::owners(r, key).ok()?)
            .map(|x| &mut x.1),
    }
}
impl Book {
    #[inline(always)]
    fn lookup(&mut self, mut user: User, oid: u64) -> Option<&mut Core> {
        if let Some(&i) = self.slots.get(&oid) {
            let o = self.orders.get_mut(i)?.as_mut().ok()?;
            if o.user != user {
                return None;
            }
            Some(&mut o.order)
        } else {
            Some(in_map(&mut owner(&mut self.users, &mut user)?.triggers, &oid)?.core_mut())
        }
    }
}

#[unsafe(no_mangle)]
pub fn detach(b: &mut Book, u: User, id: u64) {
    detach_core(b, u, id)
}
#[inline(never)]
pub fn detach_core<Id: Into<u64>>(b: &mut Book, u: User, id: Id) {
    if let Some(peer) = b.lookup(u, id.into()).and_then(|o| o.peer.take()) {
        if let Some(other) = b.lookup(u, peer) {
            other.peer = None
        }
    }
}
