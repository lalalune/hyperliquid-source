// UserOutcome execution, independently written from the #115 control flow.
// Type names and opaque payload sizes are inferred. `extern` items and the
// `ledger` bodies stand for separate target functions; they are not matched.
#![allow(improper_ctypes, dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::panic::Location;
pub type Address = [u8; 20];

#[repr(u16, align(16))]
pub enum Error {
    First([u8; 110]) = 0,
    VaultNotPermitted = 21,
    Disabled = 146,
    Fractional = 340,
    TooLong(&'static String) = 344,
    Rejected(u8) = 403,
    Last([u8; 110]) = 417,
}
#[repr(u8)]
pub enum Response {
    Other([u8; 100]) = 0,
    Done = 14,
    Error(Error) = 15,
    More = 16,
}
type R<T> = Result<T, Error>;

mod vaults {
use super::*;
#[repr(C, align(8))]
pub struct Vault {
    pub before: [u8; 0xa0],
    pub target: Address,
}
pub struct Vaults(super::book::Book<Address, Vault>);
impl Vaults { pub fn contains(&self, key: Address) -> bool { self.0.contains(&key) } }
}
mod book {
use std::collections::{BTreeMap, VecDeque};
pub enum Book<K, V> { Tree(BTreeMap<K, V>), Deque(VecDeque<(K, V)>) }
impl<K: Ord, V> Book<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Book::Tree(t) => t.get(key),
            Book::Deque(d) => d.binary_search_by(|(k, _)| k.cmp(key)).ok().map(|i| &d[i].1),
        }
    }
    pub fn contains(&self, key: &K) -> bool {
        match self {
            Book::Tree(t) => t.contains_key(key),
            Book::Deque(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
        }
    }
}
}
pub use vaults::*;
pub mod users {
use super::*;
pub fn contains(rows: &BTreeMap<Address, Vault>, key: &Address) -> bool { rows.contains_key(key) }
pub fn target(rows: &BTreeMap<Address, Vault>, key: &Address) -> Option<Address> { rows.get(key).map(|v| v.target) }
pub fn key<'a>(rows: &'a BTreeMap<Address, Vault>, key: &Address) -> Option<(&'a Address, &'a Vault)> { rows.get_key_value(key) }
pub fn locate(rows: &VecDeque<(Address, Vault)>, key: &Address) -> Result<usize, usize> { rows.binary_search_by(|(k, _)| k.cmp(key)) }
}

pub enum UserOutcome {
    Split { amount: String, outcome: u64 },
    Merge { amount: Option<String>, outcome: u64 },
    MergeQuestion { amount: Option<String>, question: u64 },
    Negate { amount: String, question: u64, outcome: u64 },
}

#[repr(C)]
pub struct Outcomes {
    head: [u64; 2],
    map: Map,
}
#[repr(C)]
pub struct Map([u64; 9]);
#[repr(C)]
pub struct Spot([u64; 0x3a]);
#[repr(C)]
pub struct Fees([u64; 0x48]);

// The node (0x283b5b0) and the first replica (0x567c830) share one record.
// The second replica (0x567d220) has 0xb70 more bytes between the two flags
// and the fee table.
#[cfg(not(wide))]
const GAP: usize = 0xa5;
#[cfg(wide)]
const GAP: usize = 0xa5 + 0xb70 / 8;
#[repr(C)]
pub struct Exchange {
    a: [u64; 16],
    outcomes: Outcomes, // 0x80, map at 0x90
    spot: Spot,         // 0xd8
    paused: bool,       // 0x2a8
    enabled: bool,      // 0x2a9
    b: [u64; GAP],
    fees: Fees,         // 0x7d8 / 0x1348
    vaults: Vaults,     // 0xa18 / 0x1588
    c: [u64; 0x2c],
    d: [u8; 2],
    flag: bool,         // 0xb9a / 0x170a
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Decimal(u32, [u32; 2], u32);

pub struct Pairs(Vec<u64>, u64, u8);
pub struct Negation(Vec<u64>, u64, u64, u64);

#[repr(C, u64)]
pub enum Plan {
    A(u8, [u8; 0xd7]) = 0,
    B(u8, [u8; 0xd7]) = 1,
    C(u8, [u8; 0xd7]) = 2,
}
#[repr(C, u64)]
pub enum Mode { A([u64; 2]), B([u64; 2]), Outcome }

pub struct SplitCall<'a> {
    user: &'a Address,
    outcome: &'a u64,
    amount: &'a String,
}

extern "Rust" {
    fn parse(s: &str) -> R<Decimal>;
    fn scale(d: &Decimal, mode: u8, precision: u8) -> R<u64>;
    fn outcome(id: u64, map: &Map) -> R<u64>;
    fn question(id: u64, map: &Map) -> R<u64>;
    fn quote(spot: &Spot, id: u64, at: &'static Location<'static>) -> Result<u64, u8>;
    fn token(id: u64, map: &Map) -> Result<u64, u8>;
    fn negate(spot: &Spot, user: Address, question: u64, outcome: u64, amount: &String, o: &Outcomes) -> Result<Negation, Reason>;
    fn negate_plan(spot: &Spot, n: Negation) -> Result<Option<Plan>, u8>;
    fn merge_question(spot: &Spot, user: &Address, question: u64, amount: Option<&String>, o: &Outcomes) -> Result<Pairs, Reason>;
    fn merge_question_plan(spot: &Spot, flag: bool, user: Address, p: Pairs, o: &Outcomes, fees: &Fees) -> Result<Option<Plan>, u8>;
    fn merge(spot: &Spot, user: Address, id: u64, amount: Option<&String>, o: &Outcomes) -> Result<Option<u64>, Reason>;
    fn merge_plan(spot: &Spot, flag: bool, user: Address, id: u64, amount: Option<u64>, o: &Outcomes, fees: &Fees) -> Result<Option<Plan>, u8>;
    fn ext(a: *const u8, b: *const u8, c: *const u8, d: u64) -> u8;
}

mod ledger {
use super::*;
#[inline(never)]
pub(super) fn apply(ex: &mut Exchange, user: &Address, p: Plan) -> u8 {
    unsafe { ext(ex as *const _ as _, user as *const _ as _, &p as *const _ as _, 1) }
}
#[inline(never)]
pub(super) fn finish(ex: &mut Exchange, user: Option<Address>, status: u8) -> R<()> {
    let mut r = std::mem::MaybeUninit::uninit();
    unsafe { ext(ex as *const _ as _, &user as *const _ as _, &mut r as *mut _ as _, status as u64); r.assume_init() }
}
#[inline(never)]
pub(super) fn split(ex: &mut Exchange, user: Address, n: usize, token: u64, mode: Mode, f: &SplitCall, at: &'static Location<'static>) -> R<u8> {
    let mut r = std::mem::MaybeUninit::uninit();
    unsafe { ext(ex as *const _ as _, &user as *const _ as _, &mut r as *mut _ as _, n as u64);
     ext(&mode as *const _ as _, at as *const _ as _, f as *const _ as _, token);
     r.assume_init() }
}

}
use ledger::*;
#[inline(always)]
fn checked(s: &'static String) -> R<&'static String> {
    if s.len() <= 100 { Ok(s) } else { Err(Error::TooLong(s)) }
}
mod amount {
    use super::*;
    pub fn validate(s: &'static String) -> R<()> {
        let d = unsafe { parse(s) }?;
        let n = unsafe { scale(&d, 0, 5) }?;
        if n % 100_000 == 0 { Ok(()) } else { Err(Error::Fractional) }
    }
}
use amount::validate;
#[inline(always)]
fn p<T, E>(r: Result<T, E>) -> Result<T, E> { Ok(r?) }
#[inline(always)]
fn route(spot: &Spot, id: u64, map: &Map) -> Option<u64> { unsafe { let q = quote(spot, id, QUOTE_AT).ok()?; let t = token(q, map).ok()?; Some(t) } }
#[inline(always)]
fn settle(ex: &mut Exchange, user: Address, r: Result<Option<Plan>, u8>) -> u8 {
    match p(r) { Ok(Some(p)) => apply(ex, &user, p), Ok(None) => 0x25, Err(s) => s }
}
const QUOTE_AT: &Location<'static> = Location::caller();
const SPLIT_AT: &Location<'static> = Location::caller();

#[inline(always)]
fn q<T, E: From<F>, F>(r: Result<T, F>) -> Result<T, E> { Ok(r?) }
pub struct Reason(u8);
impl From<Reason> for Error { #[inline(always)] fn from(r: Reason) -> Self { Error::Rejected(r.0) } }
macro_rules! t { ($e:expr) => { match q::<_, Error, _>($e) { Ok(v) => v, Err(e) => return Response::Error(e) } } }
#[no_mangle]
pub fn handler(action: &'static UserOutcome, user: &Address, ex: &mut Exchange) -> Response {
    let outcomes = &ex.outcomes;
    let spot = &ex.spot;
    let map = &ex.outcomes.map;
    if !ex.enabled { return Response::Error(Error::Disabled); }
    if ex.paused { return Response::Error(Error::Rejected(7)); }
    let flag = ex.flag;
    if ex.vaults.contains(*user) { return Response::Error(Error::VaultNotPermitted); }
    let amount = match action {
        UserOutcome::Merge { amount, .. } | UserOutcome::MergeQuestion { amount, .. } => amount.as_ref(),
        UserOutcome::Split { amount, .. } | UserOutcome::Negate { amount, .. } => Some(amount),
    };
    if let Some(s) = amount { let s = t!(checked(s)); if let Err(e) = validate(s) { return Response::Error(e) } }
    let status = unsafe { match action {
        UserOutcome::Split { amount, outcome: id } => {
            let id = t!(outcome(*id, map));
            let amount = t!(checked(amount));
            let Some(t) = route(spot, id, map) else { return Response::Error(Error::Rejected(8)) };
            t!(split(ex, *user, 1, t, Mode::Outcome, &SplitCall { user, outcome: &id, amount }, SPLIT_AT))
        }
        UserOutcome::Merge { amount, outcome: id } => {
            let id = t!(outcome(*id, map));
            let amount = match amount { Some(s) => Some(t!(checked(s))), None => None };
            let n = t!(merge(spot, *user, id, amount, outcomes));
            let r = merge_plan(spot, flag, *user, id, n, outcomes, &ex.fees);
            settle(ex, *user, r)
        }
        UserOutcome::MergeQuestion { amount, question: id } => {
            let id = t!(question(*id, map));
            let amount = match amount { Some(s) => Some(t!(checked(s))), None => None };
            let p = t!(merge_question(spot, user, id, amount, outcomes));
            let r = merge_question_plan(spot, flag, *user, p, outcomes, &ex.fees);
            settle(ex, *user, r)
        }
        UserOutcome::Negate { amount, question: q, outcome: id } => {
            let (q, id) = (*q, *id);
            let q = t!(question(q, map));
            let id = t!(outcome(id, map));
            let amount = t!(checked(amount));
            let n = t!(negate(spot, *user, q, id, amount, outcomes));
            let r = negate_plan(spot, n);
            settle(ex, *user, r)
        }
    } };
    if let Err(e) = finish(ex, Some(*user), status) { return Response::Error(e) }
    Response::Done
}

