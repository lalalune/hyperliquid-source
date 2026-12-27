//! Independent #115 reconstruction of the three arm-6 entry bodies.
//! Emits an object only. External declarations mark observed boundaries.
//! Types project the observed fields and call ABI for this compiler.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::mem::{offset_of, size_of, MaybeUninit};
use std::num::NonZeroU32;
use std::panic::Location;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct User(pub [u8; 20]);
#[repr(u16)]
pub enum Error {
    // Layout witnesses for opaque payloads. The parent constructs only Duplicate.
    Opaque([u128; 6]) = 0,
    Owned(String) = 1,
    Limit = 229,
    NameTaken = 230,
    Duplicate(User) = 231,
    Volume(f64) = 236,
    NameTooLong = 344,
    Last = 417,
}
#[repr(u8)]
pub enum Success {
    Opaque([u128; 7]) = 0,
    Child(User) = 7,
    Last = 14,
}
#[derive(Clone, Copy, PartialEq, Debug)]
struct Details {
    // Seven double comparisons precede the nonzero count, then h. The
    // compiler lays out h before count. A zero count is the None niche.
    a: f64,
    b: f64,
    c: f64,
    d: f64,
    e: f64,
    f: f64,
    g: f64,
    count: NonZeroU32,
    h: f64,
}
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(C)]
struct PolicyCore {
    a: f64,
    b: f64,
    c: f64,
    d: f64,
    e: f64,
    sub: Option<Details>,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Policy {
    core: PolicyCore,
    multiplier: f64,
}
impl PartialEq for Policy {
    #[inline(always)]
    fn eq(&self, rhs: &Self) -> bool {
        self.multiplier == rhs.multiplier && self.core == rhs.core
    }
}
#[repr(C)]
struct FeeRow {
    settings: Option<Policy>,
    rest: [u64; 12],
}
// Table values are opaque outside observed field and key offsets.
type Profile = [u64; 8];
type Holding = [u64; 10];
type Clock = [u32; 3];
#[repr(C)]
struct Row {
    name: String,
    child: User,
    owner: User,
}
#[repr(C)]
struct Tracker {
    groups: [u64; 9],
    reverse: [u64; 9],
}
#[repr(C)]
struct Fees {
    data: [u64; 22],
    accounts: Table<FeeRow>,
}
#[repr(C)]
struct Bucket<T> {
    hash: u64,
    value: T,
    key: User,
}
type Index = [usize; 4];
type Seed = (u64, u64);
#[repr(C)]
struct Table<T> {
    entries: Vec<Bucket<T>>,
    index: Index,
    seed: Seed,
}
#[repr(C)]
struct Needle<'a, T> {
    key: &'a User,
    rows: &'a [Bucket<T>],
}
#[repr(C)]
struct Occupied<'a, T>(
    &'a mut Vec<Bucket<T>>,
    std::ptr::NonNull<usize>,
    &'a mut Index,
    u64,
);
#[repr(C)]
struct Vacant<'a, T>(&'a mut Index, &'a mut Vec<Bucket<T>>, u64, User);
enum Entry<'a, T> {
    Occupied(Occupied<'a, T>),
    Vacant(Vacant<'a, T>),
}
#[repr(C)]
// Only the leading niche and the address of this object are read here.
struct Journal {
    records: Option<Vec<[u64; 31]>>,
    rest: [u64; 116],
}
#[repr(C)]
struct Event {
    tag: u64,
    name: String,
    owner: User,
    child: User,
    rest: [MaybeUninit<u8>; 128],
    context: [u8; 32],
    time: Clock,
}
#[repr(C)]
pub struct State {
    marker: u32,
    marker_pad: u32,
    left: u64,
    gap: [u8; 24],
    right: u64,
    head: [u8; 0x30],
    time: Clock,
    p0: [u8; 0x3f0 - 0x6c],
    holdings: Table<Holding>,
    p1: [u8; 0x7c0 - 0x438],
    #[cfg(recording)]
    p2: [u8; 0xf58 - 0x7c0],
    #[cfg(recording)]
    journal: Journal,
    #[cfg(recording)]
    descriptor: [u64; 3],
    #[cfg(recording)]
    channel: u8,
    #[cfg(recording)]
    p3: [u8; 7],
    gap0: [u8; 0x18],
    fees: Fees,
    gap1: [u8; 0x968 - 0x8d0],
    users: Table<Profile>,
    gap2: [u8; 0xb9a - 0x9b0],
    mode: u8,
    gap3: [u8; 0x3c58 - 0xb9b],
    tracker: Tracker,
}
// A chained iteration starts with the owner, then the optional row list.
// Its two inner slice iterators have not yet been initialized at the call.
struct Segments<'a> {
    leading: Option<User>,
    ranges: Option<(
        Option<Option<&'a Vec<Row>>>,
        Option<std::slice::Iter<'a, Row>>,
        Option<std::slice::Iter<'a, Row>>,
    )>,
}

// The compiler must retain the distinction between direct functions and
// cross-unit calls through GOT slots. Direct functions below are ABI adapters.
// Their callees, and all other external bodies, are outside these windows.
unsafe extern "Rust" {
    fn derive_key(t: &Tracker, u: &User, time: &Clock) -> Result<User, Error>;
    fn append(
        t: &mut Tracker,
        u: &User,
        label: &mut std::mem::ManuallyDrop<String>,
        volume: u64,
        time: &Clock,
    ) -> Result<Row, Error>;
    fn get_policy(f: &Fees, u: &User) -> Policy;
    fn read_children<'a>(t: &'a Tracker, key: &User) -> Option<&'a Vec<Row>>;
    fn read_volume(s: Segments, seed: u64, ex: &State) -> u64;
    fn volume_pair(state: &State, u: &mut User) -> (u64, u64);
    fn overflow(kind: u8, location: &'static Location<'static>);
    fn get_context(mode: u8, right: u64, left: u64, index: u64) -> [u8; 32];
    fn now() -> Clock;
    fn push_event(j: &mut Journal, c: u8, now: Clock, e: Event, d: [u64; 3]);

    fn user_index<'a>(
        ix: &'a Index,
        h: u64,
        n: Needle<Profile>,
    ) -> Option<std::ptr::NonNull<usize>>;
    fn policy_index<'a>(
        ix: &'a Index,
        h: u64,
        n: Needle<FeeRow>,
    ) -> Option<std::ptr::NonNull<usize>>;
    fn user_slot(e: Entry<'_, Profile>) -> &mut Profile;
    fn policy_slot(e: Entry<'_, FeeRow>) -> &mut FeeRow;
    fn holding_entry(m: &mut Table<Holding>, u: User) -> Entry<'_, Holding>;
    fn holding_hashed<'a>(m: &'a mut Table<Holding>, h: u64, u: &mut User) -> Entry<'a, Holding>;
    fn holding_slot(e: Entry<'_, Holding>) -> &mut Holding;
}
#[inline(never)]
fn children<'a>(t: &'a Tracker, u: &User) -> Option<&'a Vec<Row>> {
    unsafe { read_children(t, u) }
}
#[inline(never)]
fn sum(s: Segments, seed: u64, ex: &State) -> u64 {
    unsafe { read_volume(s, seed, ex) }
}
#[inline(never)]
fn volumes(state: &State, u: &mut User) -> (u64, u64) {
    unsafe { volume_pair(state, u) }
}
#[inline(never)]
fn context(mode: u8, right: u64, left: u64, index: u64) -> [u8; 32] {
    unsafe { get_context(mode, right, left, index) }
}
// A leaf boundary taking two seed words and a borrowed 20-byte key.
// Model the observed non-unwinding SysV call. No C source origin is assumed.
#[inline(never)]
extern "C" fn hash(a: u64, b: u64, u: &User) -> u64 {
    unsafe { user_hash(a, b, u) }
}
#[inline(never)]
fn find_user<'a>(ix: &'a Index, h: u64, n: Needle<Profile>) -> Option<std::ptr::NonNull<usize>> {
    unsafe { user_index(ix, h, n) }
}
#[inline(never)]
fn find_policy<'a>(ix: &'a Index, h: u64, n: Needle<FeeRow>) -> Option<std::ptr::NonNull<usize>> {
    unsafe { policy_index(ix, h, n) }
}
#[inline(never)]
fn profile(e: Entry<'_, Profile>) -> &mut Profile {
    unsafe { user_slot(e) }
}
#[inline(never)]
fn settings(e: Entry<'_, FeeRow>) -> &mut FeeRow {
    unsafe { policy_slot(e) }
}
#[inline(never)]
fn holding_key<'a>(m: &'a mut Table<Holding>, u: &User) -> Entry<'a, Holding> {
    unsafe { holding_entry(m, *u) }
}
#[inline(never)]
fn holding_key_h<'a>(m: &'a mut Table<Holding>, h: u64, u: &mut User) -> Entry<'a, Holding> {
    unsafe { holding_hashed(m, h, u) }
}
#[inline(never)]
fn holdings(e: Entry<'_, Holding>) -> &mut Holding {
    unsafe { holding_slot(e) }
}
#[inline(never)]
fn record(j: &mut Journal, c: u8, ts: Clock, e: Event, d: [u64; 3]) {
    unsafe { push_event(j, c, ts, e, d) }
}

impl Table<Profile> {
    #[inline(always)]
    fn duplicate(&self, u: &User) -> bool {
        match self.entries.len() {
            0 => false,
            1 => *u == self.entries[0].key,
            _ => {
                let h = hash(self.seed.0, self.seed.1, u);
                self.find_hashed(h, u)
            }
        }
    }
}
impl<T> Table<T> {
    #[inline(always)]
    fn entry(
        &mut self,
        key: &User,
        find: for<'a, 'b> fn(&'a Index, u64, Needle<'b, T>) -> Option<std::ptr::NonNull<usize>>,
    ) -> Entry<'_, T> {
        // Hash the source and give the entry object its own copy.
        let u = *key;
        let h = hash(self.seed.0, self.seed.1, key);
        let n = Needle {
            key: &u,
            rows: &self.entries,
        };
        let i = &mut self.index;
        if let Some(found) = find(i, h, n) {
            Entry::Occupied(Occupied(&mut self.entries, found, i, h))
        } else {
            Entry::Vacant(Vacant(i, &mut self.entries, h, u))
        }
    }
}
impl State {
    #[inline(always)]
    fn total(&self, u: User) -> u64 {
        let list = children(&self.tracker, &{ u });
        #[cfg(not(central))]
        {
            sum(
                Segments {
                    leading: Some(u),
                    ranges: Some((Some(list), None, None)),
                },
                0,
                self,
            )
        }
        #[cfg(central)]
        {
            let mut n = volumes(self, &mut { u }).0;
            if let Some(rows) = list {
                n = rows.iter().fold(n, |n, r| {
                    let v = volumes(self, &mut { r.child }).0;
                    n.checked_add(v).unwrap_or_else(|| {
                        unsafe { overflow(0, Location::caller()) };
                        n.saturating_add(v)
                    })
                });
            }
            n
        }
    }
}
#[inline(never)]
#[no_mangle]
pub fn create(name: &String, user: User, state: &mut State) -> Result<Success, Error> {
    let time = state.time;
    let address = unsafe { derive_key(&state.tracker, &{ user }, &{ time }) }?;
    if state.users.duplicate(&address) {
        return Err(Error::Duplicate(address));
    }
    let total = state.total(user);
    // SAFETY: String storage may not exceed isize::MAX bytes. Expose that
    // invariant at the clone so no impossible capacity error is generated.
    unsafe { std::hint::assert_unchecked(name.len() <= isize::MAX as usize) };
    // The append boundary consumes the cloned allocation on either branch.
    // Its returned row has its own label to drop or hand off to the recorder.
    let row = {
        let mut label = std::mem::ManuallyDrop::new(name.as_str().to_owned());
        let owner = user;
        let stamp = time;
        unsafe { append(&mut state.tracker, &owner, &mut label, total, &stamp) }
    }?;

    // Use the key returned by append. The preliminary key is only for
    // duplicate detection and its error payload.
    let child = from_ref(&row.child);
    let inherited = unsafe { get_policy(&state.fees, &{ user }) };
    let current = unsafe { get_policy(&state.fees, &{ child }) };
    if inherited != current {
        settings(state.fees.accounts.entry(&child, find_policy)).settings = Some(inherited);
    }
    profile(state.users.entry(&child, find_user));
    #[cfg(central)]
    {
        let m = &mut state.holdings;
        let mut k = child;
        let h = hash(m.seed.0, m.seed.1, &child);
        holdings(holding_key_h(m, h, &mut k));
    }
    #[cfg(not(central))]
    holdings(holding_key(&mut state.holdings, &child));
    // The call can have effects even when no recording sink is active.
    let ctx;
    if state.marker == 1 {
        ctx = context(state.mode, state.right, state.left, 0)
    } else {
        ctx = [0; 32]
    };
    #[cfg(recording)]
    {
        emit(state, row.name, user, child, ctx, time)
    }
    #[cfg(not(recording))]
    {
        let _ = ctx;
        drop(row.name);
    }
    Ok(Success::Child(child))
}
#[cfg(not(test))]
mod alloc {
    use super::*;
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(pointer: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if l.align() <= 8 && l.size() >= l.align() {
                _rjem_malloc(l.size())
            } else {
                System.alloc(l)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if l.align() <= 8 && l.size() >= l.align() {
                _rjem_sdallocx(p, l.size(), 0)
            } else {
                System.dealloc(p, l)
            }
        }
    }
}
const _: () = {
    let shift = if cfg!(recording) { 0xb70 } else { 0 };
    assert!(offset_of!(State, tracker) == 0x3c58 + shift);
    assert!(offset_of!(State, fees) == 0x7d8 + shift);
    assert!(offset_of!(State, users) == 0x968 + shift);
    assert!(offset_of!(State, mode) == 0xb9a + shift);
    assert!(size_of::<Event>() == 248);
    assert!(size_of::<Entry<Profile>>() == 48);
    assert!(size_of::<Policy>() == 120);
    assert!(size_of::<Row>() == 64);
    assert!(offset_of!(Row, child) == 24 && offset_of!(Row, owner) == 44);
    assert!(offset_of!(Bucket<Profile>, key) == 72);
    assert!(offset_of!(Bucket<FeeRow>, key) == 232);
    assert!(offset_of!(Details, count) == 64 && offset_of!(Details, h) == 56);
    assert!(offset_of!(State, holdings) == 0x3f0 && offset_of!(State, time) == 0x60);
    assert!(offset_of!(Event, context) == 200 && offset_of!(Event, time) == 232);
    assert!(size_of::<Error>() == 112 && size_of::<Result<Success, Error>>() == 128);
    assert!(size_of::<Result<Row, Error>>() == 112);
    #[cfg(recording)]
    {
        assert!(offset_of!(State, journal) == 0xf58);
        assert!(offset_of!(State, descriptor) == 0x1310);
        assert!(offset_of!(State, channel) == 0x1328);
    }
};
// Retain addressable call boundaries when emitting this standalone object.
fn main() {
    black_box(create as *const ());
    black_box(sum as *const ());
    black_box(context as *const ());
    black_box(children as *const ());
}

impl Table<Profile> {
    #[inline(always)]
    fn find_hashed(&self, h: u64, k: &User) -> bool {
        let q = Needle {
            key: k,
            rows: &self.entries,
        };
        find_user(&self.index, h, q).is_some()
    }
}
#[inline(always)]
fn from_ref(key: &User) -> User {
    let mut child = User([0; 20]);
    child.0.copy_from_slice(&key.0);
    child
}
#[cfg(recording)]
#[inline(always)]
fn emit(state: &mut State, label: String, user: User, child: User, ctx: [u8; 32], time: Clock) {
    if state.journal.records.is_some() {
        let channel = state.channel;
        let ts = unsafe { now() }; // Only initialized event fields are passed on. The unused action
                                   // payload and compiler padding have no semantic content.
        let mut e = Event {
            name: label,
            time: [0; 3],
            context: [0; 32],
            owner: User([0; 20]),
            child: User([0; 20]),
            tag: 0,
            rest: [MaybeUninit::uninit(); 128],
        };
        e.time = time;
        e.context = ctx;
        e.owner = user;
        e.child = child;
        e.tag = (1u64 << 63) + 7;
        record(&mut state.journal, channel, ts, e, state.descriptor);
    }
}
unsafe extern "C" {
    fn user_hash(a: u64, b: u64, u: &User) -> u64;
}
