//! RE-010 #3924. Static Linux x86-64 node #115 action 64 probe.
//! The names are descriptive. Unknown dispatch dependencies have declared ABIs.
//! Only the compiler function named driver is compared here.
#![allow(
    private_interfaces,
    unexpected_cfgs,
    dead_code,
    unused_imports,
    unsafe_op_in_unsafe_fn
)]
use std::collections::{VecDeque, btree_map, vec_deque};

#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1;
use l1::L1Map as Map;
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
pub struct Address([u8; 20]);
impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
// The final option models the default tag at +196. Payload meaning is unknown.
// Offsets are checked below because the layout uses Rust field ordering.
pub struct User {
    trailing: Option<[u8; 20]>,
    rates: Option<[u64; 15]>,
    previous: Map<u64, [u64; 3]>,
    day: u32,
    tokens: Map<u64, [u64; 6]>,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<User>() == 224);
    assert!(offset_of!(User, rates) == 0);
    assert!(offset_of!(User, previous) == 128);
    assert!(offset_of!(User, tokens) == 160);
    assert!(offset_of!(User, day) == 192);
    assert!(offset_of!(User, trailing) == 196);
};
use std::alloc::{GlobalAlloc, Layout};
struct Alloc;
#[cfg_attr(not(test), global_allocator)]
static ALLOC: Alloc = Alloc;
unsafe extern "C" {
    fn _rjem_malloc(n: usize) -> *mut u8;
    fn _rjem_mallocx(n: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, n: usize, flags: i32);
}
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l);
        if f == 0 {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), f)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(l))
    }
}
// The recording copy shifts only the late state fields.
const DELTA: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
pub struct Time {
    day: i32,
    seconds: u32,
    nanos: u32,
}
impl Time {
    fn minute(&self) -> u32 {
        self.seconds / 3600 * 60 + (self.seconds / 60) % 60
    }
}
#[repr(C)]
pub struct Market {
    head: [u64; 10],
    id: u64,
    tail: [u8; 0x510 - 0x58],
}
// The primary volume helper receives a pointer into the state at +0x80.
// Only the conditional token lookup at the beginning is identified here.
#[repr(C)]
pub struct Primary {
    has: u32,
    token: u64,
    opaque: [u8; 0x590 - 0x90],
}
#[repr(C)]
pub struct State {
    head: [u8; 0x60],
    now: Time,
    pad: [u8; 0x80 - 0x6c],
    base: Primary,
    fee: Map<u64, u64>,
    collected: Map<u64, u64>,
    p1: [u8; 0x7c0 + DELTA - 0x5d0],
    markets: Vec<Market>,
    p2: [u8; 0x884 - 0x7d8],
    double: bool,
    users: Owners,
    p3: [u8; 0x968 - 0x8d0],
    groups: Vec<[u64; 12]>,
    p4: [u8; 0xb9a - 0x980],
    mode: u8,
}
// Tags 0/1 settle, 2 only replaces the payload, and 3 terminates this batch.
// Niche layout is constrained only for a well-formed row.
#[repr(C)]
pub struct Update {
    tag: Option<Option<bool>>,
    day: u32,
    rates: [u64; 15],
    key: Address,
}
type Row = Update;
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Row>() == 152);
    assert!(
        offset_of!(Row, day) == 4 && offset_of!(Row, rates) == 8 && offset_of!(Row, key) == 128
    );
    assert!(offset_of!(State, now) == 0x60 && offset_of!(State, base) == 0x80);
    assert!(offset_of!(State, fee) == 0x590 && offset_of!(State, collected) == 0x5b0);
    assert!(
        offset_of!(State, markets) == 0x7c0 + DELTA && offset_of!(State, double) == 0x884 + DELTA
    );
    assert!(offset_of!(State, groups) == 0x968 + DELTA);
    assert!(size_of::<Market>() == 0x510 && offset_of!(Market, id) == 0x50);
    assert!(offset_of!(State, mode) == 0xb9a + DELTA);
    assert!(offset_of!(State, users) == 0x888 + DELTA);
};
type Rows = Vec<(Address, Vec<Row>)>;
type Grouped = Map<Address, Vec<Row>>;
type Context<'a> = (&'a State, &'a i32, &'a u64, &'a Option<u64>);
type Input<'a> = (&'a [[u64; 12]], &'a Context<'a>);
#[cfg(not(test))]
unsafe extern "Rust" {
    fn get_primary(s: &Primary, date: i32, n: u32) -> u64;
    fn get_market(s: &Market, date: i32, n: u32) -> u64;
    fn select_rows(input: Input) -> Rows;
    fn collect_map(input: Rows) -> Grouped;
    #[cold]
    fn report_overflow(kind: u8, loc: &'static std::panic::Location);
}
#[inline(never)]
pub fn primary(s: &Primary, date: i32, n: u32) -> u64 {
    unsafe { get_primary(s, date, n) }
}
#[inline(never)]
pub fn market(s: &Market, date: i32, n: u32) -> u64 {
    unsafe { get_market(s, date, n) }
}
#[inline(never)]
pub fn select(input: Input) -> Rows {
    unsafe { select_rows(input) }
}
#[inline(never)]
pub fn construct(rows: Rows) -> Grouped {
    unsafe { collect_map(rows) }
}
#[inline(never)]
pub fn gather(input: &Input) -> Grouped {
    unsafe { collect_map(select_rows(*input)) }
}
pub enum Owned {
    Small(vec_deque::IntoIter<(Address, Vec<Row>)>),
    Large(btree_map::IntoIter<Address, Vec<Row>>),
}
impl Iterator for Owned {
    type Item = (Address, Vec<Row>);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(s) => s.next(),
            Self::Large(s) => s.next(),
        }
    }
}
// Distinct quantity types lead to two Location records. Overflow is reported
// first, with saturation only on return from the reporting call.
fn add(x: u64, y: u64) -> u64 {
    match x.checked_add(y) {
        Some(sum) => sum,
        None => {
            unsafe {
                report_overflow(0, std::panic::Location::caller());
            }
            x.saturating_add(y)
        }
    }
}
fn volume(x: u64, y: u64) -> u64 {
    match x.checked_add(y) {
        Some(sum) => sum,
        None => {
            unsafe {
                report_overflow(0, std::panic::Location::caller());
            }
            x.saturating_add(y)
        }
    }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn driver(s: &mut State, last: &Time) {
    let opt = launch(s);
    if if s.mode == 2 {
        last.minute() == s.now.minute()
    } else {
        last.day >= s.now.day
    } {
        return;
    }
    let now = s.now.day;
    let total = volume_all(s, now);
    let (map, mut credit) = {
        let ctx: Context = (s, &now, &total, &opt);
        #[cfg(not(upper))]
        {
            let input: Input = (&s.groups, &ctx);
            (gather(&input), 0)
        }
        #[cfg(upper)]
        {
            (construct(select((&s.groups, &ctx))), 0)
        }
    };
    // Keep the upper collector result distinct from the map consumed by
    // the iterator. This ownership round trip influences scalar replacement.
    #[cfg(upper)]
    let map = std::mem::ManuallyDrop::new(map);
    #[cfg(upper)]
    let map = std::mem::ManuallyDrop::into_inner(map);
    let iter = match map {
        Map::Small(a) => Owned::Small(a.into_iter()),
        Map::Large(a) => Owned::Large(a.into_iter()),
    };
    for (_, rows) in iter {
        for row in &rows {
            let tag = row.tag;
            #[cfg(not(late_day))]
            let day = row.day;
            let Some(tag) = tag else {
                break;
            };
            #[cfg(late_day)]
            let day = row.day;
            #[cfg(upper)]
            let key = &row.key;
            let rates = row.rates;
            #[cfg(not(upper))]
            let hash = fingerprint(s.users.seed[0], s.users.seed[1], &row.key);
            #[cfg(not(upper))]
            let user = s.users.get_or_default(hash, row.key);
            #[cfg(upper)]
            let hash = fingerprint(s.users.seed[0], s.users.seed[1], key);
            #[cfg(upper)]
            let user = s.users.entry(hash, *key).or_default();
            user.rates = Some(rates);
            if let Some(keep) = tag {
                let cell = or_tokens(entry_tokens(&mut user.tokens, 0));
                let carried = if keep {
                    let sum = add_ref(&cell[5], &cell[1]);
                    cell[1] = sum;
                    0
                } else {
                    cell[5]
                };
                cell[5] = 0;
                user.day = day;
                credit = add(credit, carried);
            }
        }
    }
    if credit != 0 {
        let x = or_credit(entry_credit(&mut s.collected, 0));
        *x = add(*x, credit)
    }
}
// Retaining the companion uses keeps arguments 14 and 0 unspecialized.
fn main() {
    #[cfg(all(upper, not(no_companion)))]
    std::hint::black_box(create as fn(usize) -> Owners);
    std::hint::black_box(driver as fn(&mut State, &Time));
    std::hint::black_box((
        primary as fn(&Primary, i32, u32) -> u64,
        market as fn(&Market, i32, u32) -> u64,
        entry_tokens as fn(&mut Map<u64, [u64; 6]>, u64) -> l1::Entry<u64, [u64; 6]>,
        entry_credit as fn(&mut Map<u64, u64>, u64) -> l1::Entry<u64, u64>,
    ));
}

#[inline(never)]
pub fn search(rows: &VecDeque<(u64, u64)>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}
#[inline(never)]
pub fn entry_tokens(map: &mut Map<u64, [u64; 6]>, key: u64) -> l1::Entry<'_, u64, [u64; 6]> {
    map.entry(key)
}
#[inline(never)]
pub fn entry_credit(map: &mut Map<u64, u64>, key: u64) -> l1::Entry<'_, u64, u64> {
    map.entry(key)
}
#[inline(never)]
pub fn or_tokens(e: l1::Entry<'_, u64, [u64; 6]>) -> &mut [u64; 6] {
    e.or_default()
}
#[inline(never)]
pub fn or_credit(e: l1::Entry<'_, u64, u64>) -> &mut u64 {
    e.or_default()
}
impl Default for User {
    fn default() -> Self {
        Self {
            trailing: None,
            rates: None,
            previous: Default::default(),
            tokens: Default::default(),
            day: 0,
        }
    }
}

// Compact view of IndexMap<Address, User>. The bucket value, stored hash
// and key begin at +0, +224 and +232. Only the calls made by driver count.
type Cells = Vec<Bucket>;
#[repr(C)]
struct Bucket {
    u: User,
    hash: u64,
    key: Address,
}
#[cfg(not(upper))]
#[repr(C)]
pub struct Table {
    control: std::ptr::NonNull<u8>,
    mask: usize,
    free: usize,
    len: usize,
}
#[repr(C)]
pub struct Owners {
    cells: Cells,
    indices: Table,
    seed: [u64; 2],
}
#[cfg(not(upper))]
struct EqBy<'a>(&'a Address, &'a [Bucket]);
#[cfg(not(upper))]
type Found = std::ptr::NonNull<usize>;
#[cfg(not(upper))]
struct Taken<'a> {
    cells: &'a mut Cells,
    found: Found,
    table: &'a mut Table,
    hash: u64,
}
#[cfg(not(upper))]
struct Available<'a> {
    table: &'a mut Table,
    cells: &'a mut Cells,
    hash: u64,
    address: Address,
}
#[cfg(not(upper))]
enum Position<'a> {
    Taken(Taken<'a>),
    Available(Available<'a>),
}
#[cfg(not(test))]
unsafe extern "C" {
    fn compute_hash(k0: u64, k1: u64, key: &Address) -> u64;
}
#[cfg(not(any(test, upper)))]
unsafe extern "Rust" {
    fn locate(t: &Table, h: u64, q: EqBy) -> Option<Found>;
    fn ensure(p: Position<'_>) -> &mut User;
}
#[inline(never)]
pub extern "C" fn fingerprint(k0: u64, k1: u64, key: &Address) -> u64 {
    unsafe { compute_hash(k0, k1, key) }
}
#[cfg(not(upper))]
#[inline(never)]
pub fn find(t: &Table, h: u64, q: EqBy) -> Option<Found> {
    unsafe { locate(t, h, q) }
}
#[cfg(not(upper))]
#[inline(never)]
pub fn or_default(p: Position<'_>) -> &mut User {
    unsafe { ensure(p) }
}
#[cfg(not(upper))]
impl Owners {
    #[inline(always)]
    fn get_or_default(&mut self, hash: u64, address: Address) -> &mut User {
        let cells = &mut self.cells;
        let table = &mut self.indices;
        let e = match find(table, hash, EqBy(&address, cells)) {
            Some(found) => Position::Taken(Taken {
                cells,
                found,
                table,
                hash,
            }),
            None => Position::Available(Available {
                table,
                cells,
                hash,
                address,
            }),
        };
        or_default(e)
    }
}
const _: () = {
    assert!(std::mem::size_of::<Position>() == 48);
    assert!(std::mem::size_of::<Table>() == 32);
    assert!(std::mem::offset_of!(Bucket, key) == 232);
    assert!(std::mem::offset_of!(Owners, indices) == 24);
    assert!(std::mem::offset_of!(Owners, seed) == 56);
    assert!(std::mem::size_of::<Bucket>() == 256);
};

#[inline(always)]
fn volume_all(s: &State, now: i32) -> u64 {
    let mut total = primary(&s.base, now, 14);
    if s.double {
        total = volume(total, total)
    }
    for dex in &s.markets {
        if s.mode != 2 || matches!(dex.id, 0 | 18 | 44 | 53 | 55 | 58 | 59 | 60 | 108 | 109) {
            total = volume(total, market(dex, now, 14));
        }
    }
    total
}

#[inline(always)]
fn launch(s: &State) -> Option<u64> {
    if s.base.has == 1 {
        let key = s.base.token;
        match &s.fee {
            Map::Small(r) => search(r, &key).ok().and_then(|i| r.get(i)).map(|(_, v)| v),
            Map::Large(t) => t.get(&key),
        }
        .copied()
    } else {
        None
    }
}

fn add_ref(incoming: &u64, balance: &u64) -> u64 {
    add(*balance, *incoming)
}

#[cfg(test)]
mod cases;
#[cfg(test)]
use cases::*;

// The two upper copies search the hash table inside the driver and
// call the insertion boundary only on a vacant key.
#[cfg(upper)]
use hashbrown::hash_table::{HashTable, OccupiedEntry};
#[cfg(upper)]
type Table = HashTable<usize>;

#[cfg(upper)]
struct Taken<'a> {
    cells: &'a mut Cells,
    found: OccupiedEntry<'a, usize>,
}
#[cfg(upper)]
struct Available<'a> {
    table: &'a mut Table,
    cells: &'a mut Cells,
    hash: u64,
    address: Address,
}
#[cfg(upper)]
enum Position<'a> {
    Taken(Taken<'a>),
    Available(Available<'a>),
}
#[cfg(all(upper, not(test)))]
unsafe extern "Rust" {
    fn append<'a>(t: &'a mut Table, c: &'a mut Cells, h: u64, k: Address, v: User) -> Taken<'a>;
}
#[cfg(upper)]
#[inline(never)]
fn insert_unique<'a>(
    t: &'a mut Table,
    c: &'a mut Cells,
    h: u64,
    k: &Address,
    v: User,
) -> Taken<'a> {
    unsafe { append(t, c, h, *k, v) }
}
#[cfg(upper)]
impl<'a> Taken<'a> {
    #[inline]
    fn into_mut(self) -> &'a mut User {
        let index = *self.found.get();
        &mut self.cells[index].u
    }
}
#[cfg(upper)]
impl<'a> Position<'a> {
    #[inline]
    fn or_default(self) -> &'a mut User {
        match self {
            Self::Taken(p) => p.into_mut(),
            Self::Available(v) => {
                insert_unique(v.table, v.cells, v.hash, &v.address, User::default()).into_mut()
            }
        }
    }
}
#[cfg(upper)]
#[inline(always)]
fn equivalent<'a>(k: &'a Address, rows: &'a [Bucket]) -> impl FnMut(&usize) -> bool + 'a {
    move |&i| *k == rows[i].key
}
#[cfg(upper)]
impl Owners {
    #[inline]
    fn entry(&mut self, hash: u64, address: Address) -> Position<'_> {
        let cells = &mut self.cells;
        let table = &mut self.indices;
        let e = match table.find_entry(hash, equivalent(&address, cells)) {
            Ok(found) => Position::Taken(Taken { cells, found }),
            Err(vacant) => Position::Available(Available {
                table: vacant.into_table(),
                cells,
                hash,
                address,
            }),
        };
        e
    }
}

// An additional user of HashTable affects how rustc partitions the
// collection drop glue between codegen units. Never called by the probe.
#[cfg(upper)]
#[inline(never)]
fn create(n: usize) -> Owners {
    Owners {
        cells: Vec::with_capacity(n),
        indices: Table::with_capacity(n),
        seed: [0; 2],
    }
}
