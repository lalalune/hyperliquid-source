//! State fields that the function reads, and the boundaries of its callees.
use crate::err::L1Error;
use crate::qtys::Wei;
use crate::spot_meta::SpotMeta;
use books::Books;
use std::hint::black_box;

pub type User = [u8; 20];

/// Every boundary may unwind, as the exception table of the node assumes.
#[inline(always)]
fn boundary() { assert!(black_box(true)); }

#[repr(C)]
pub struct Fees(pub [u64; 3]);
#[repr(C)]
pub struct Ledger { _p: [u64; 2], pub meta: SpotMeta, _q: [u8; 0x5b0 - 0xc0], pub fees: Fees }

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);
#[repr(C)]
pub struct Context { pub tag: u32, pub index: u64, _p: [u64; 3], pub height: u64, _q: [u64; 6], pub time: Time }

/// Hash of the transaction (0x421dc00).
#[inline(never)]
pub(crate) fn event_hash(kind: u8, height: u64, index: u64, sub: u64) -> [u64; 4] {
    boundary();
    black_box(sub);
    black_box((kind, height, index));
    black_box([0; 4])
}

impl Context {
    pub fn hash(&self, kind: u8) -> [u64; 4] { if self.tag == 1 { event_hash(kind, self.height, self.index, 0) } else { [0; 4] } }
}

/// Event of the log (0xb0 bytes); only the variant that is built here carries its fields.
pub enum Event { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, Deposit { token: String, amount: f64 }, Largest(String, [u64; 19]) }

#[repr(C)]
pub struct Sink(pub [u8; 1]);
impl Sink {
    /// Event log (0x3fbb2a0, 0x51fb310).
    #[inline(never)]
    pub fn send(&mut self, users: Vec<User>, time: Time, hash: &[u64; 4], event: Event) {
        boundary();
        black_box((&mut self.0, users.as_ptr(), &time, hash, &event as *const Event as usize));
    }
}

/// Entry of the ordered map of fees (0x4dc0cd0, 0x4da6840).
pub struct Entry<'a>(pub &'a mut Fees, [u64; 6]);
impl Fees {
    #[inline(never)]
    pub(crate) fn entry(&mut self, token: usize) -> Entry<'_> {
        boundary();
        black_box(token);
        Entry(self, black_box([0; 6]))
    }
}
impl<'a> Entry<'a> {
    #[inline(never)]
    pub(crate) fn or_default(self) -> &'a mut Wei {
        boundary();
        black_box(&self.1);
        unsafe { &mut *black_box(self.0 as *mut Fees as *mut Wei) }
    }
}

impl Ledger {
    /// Raises the hold of a balance; false when it is too small (0x3bf4b00).
    #[inline(never)]
    pub fn hold(&mut self, user: User, token: usize, amount: Wei) -> bool {
        boundary();
        black_box((self as *mut _ as usize, &user, token, amount.0));
        black_box(true)
    }
    /// Balance change (0x3bfa910).
    #[inline(never)]
    pub(crate) fn apply(&mut self, user: User, token: usize, mode: u32, amount: Wei, fee: u64) {
        boundary();
        black_box((self as *mut _ as usize, &user, token));
        black_box((mode, amount.0, fee));
    }
}

/// Name of a token (0x421b2e0).
#[inline(never)]
pub fn token_name(token: usize, meta: &SpotMeta) -> String {
    boundary();
    black_box(meta as *const _ as usize);
    black_box(String::with_capacity(token))
}

/// Active validators (0x36c8430).
#[repr(C)]
pub struct Validators(pub [u64; 2]);
impl Validators {
    #[inline(never)]
    pub fn is_active(&self, user: &User) -> bool {
        boundary();
        black_box((&self.0, user));
        black_box(true)
    }
}

/// Gas auction: the last price that was paid.
#[repr(C)]
pub struct Auction { pub paid: Option<Wei>, pub rest: [u64; 2] }

/// Request of an admission (0x30 bytes).
pub struct Request<'a> { pub user: User, pub limit: Option<u64>, pub flags: [bool; 2], pub auction: Option<&'a Auction> }
/// What the admission costs.
pub struct Admission { pub cost: Wei, pub token: usize, pub reserved: bool }
/// Admission and limit (0x55ba3c0).
#[inline(never)]
pub(crate) fn admit<S>(state: &S, request: &Request) -> Result<Admission, L1Error> {
    boundary();
    black_box((state as *const S as usize, request.limit, request.auction.map(|a| a.rest[0]), &request.user, request.flags));
    black_box(Err(L1Error::InvalidSpot(0)))
}

macro_rules! state {
    ($name:ident { $($body:tt)* }) => { #[repr(C)] pub struct $name { pub context: Context, _p0: [u64; 2], pub ledger: Ledger, $($body)* } };
}
state!(StateA { _p1: [u8; 0xb9a - 0x5c8], pub kind: u8, pub sink: Sink, _p2: [u8; 0x3a80 - 0xb9c], pub auction: Option<Auction>, _p3: [u8; 0x3ad8 - 0x3aa0], pub books: Books, _p4: [u8; 0x3f08 - 0x3b00], pub validators: Validators });
state!(StateB { _p1: [u8; 0x7c0 - 0x5c8], pub sink: Sink, _p2: [u8; 0x170a - 0x7c1], pub kind: u8, _p3: [u8; 0x45f0 - 0x170b], pub auction: Option<Auction>, _p4: [u8; 0x4648 - 0x4610], pub books: Books, _p5: [u8; 0x4a78 - 0x4670], pub validators: Validators });
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(StateA, ledger) == 0x80 && offset_of!(StateA, kind) == 0xb9a && offset_of!(StateA, auction) == 0x3a80 && offset_of!(StateA, books) == 0x3ad8 && offset_of!(StateA, validators) == 0x3f08);
    assert!(offset_of!(StateB, sink) == 0x7c0 && offset_of!(StateB, kind) == 0x170a && offset_of!(StateB, auction) == 0x45f0 && offset_of!(StateB, books) == 0x4648 && offset_of!(StateB, validators) == 0x4a78);
};

/// Adds the book of a pair (0x591e620).
#[inline(never)]
pub(crate) fn add_book(books: &mut Books, pair: usize, px: u64) {
    boundary();
    black_box((books as *mut _ as usize, pair, px));
}

#[inline(never)]
fn other_hash(kind: u8, a: u64) -> [u64; 4] { event_hash(kind, a, a, a) }
#[inline(never)]
pub fn keep() { black_box(other_hash as fn(u8, u64) -> [u64; 4]); }
