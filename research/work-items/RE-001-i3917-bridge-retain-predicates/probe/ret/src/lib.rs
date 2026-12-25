//! RE-001 #3917 probe (MIT): the hybrid map L1Map and the retain calls whose VecDeque and BTreeMap arms are
//! compared with #115. Type, field and function names are inferred; only layouts and code are evidence.
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Address = [u8; 20];

/// 32 bytes: a VecDeque, or a BTreeMap in the capacity niche.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 32 };
    fn shrink(&mut self) {
        if let L1Map::Large(m) = self && m.len() < Self::RING_ROWS {
            *self = L1Map::Small(std::mem::take(m).into_iter().collect());
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        match self {
            L1Map::Small(v) => {
                v.retain_mut(|(k, t)| f(k, t));
                self.shrink();
            }
            L1Map::Large(m) => {
                m.retain(f);
                self.shrink();
            }
        }
    }
}

/// Process arguments, read once. The callers keep only the initialisation check. The static is private to a
/// module of the crate that holds the closures: from another crate it would be reached through the GOT, and
/// with the check written inside the closure the deque fields are not kept in registers.
mod args {
    unsafe extern "Rust" {
        fn init_args() -> [u64; 3];
    }
    static ARGS: std::sync::LazyLock<[u64; 3]> = std::sync::LazyLock::new(|| unsafe { init_args() });
    pub fn touch() {
        std::sync::LazyLock::force(&ARGS);
    }
}

pub struct Inner {
    pub name: String,
    pub rest: [u64; 24],
}

/// 88-byte value whose drop glue stays out of line.
pub struct Row88 {
    pub by_id: BTreeMap<u64, String>,
    pub list: Vec<u64>,
    pub inner: L1Map<u64, Inner>,
    pub n: u64,
}

#[unsafe(no_mangle)]
pub fn drop_listed_rows(m: &mut L1Map<Address, Row88>, set: &BTreeSet<Address>) {
    m.retain(|k, _| !set.contains(k));
}

#[unsafe(no_mangle)]
pub fn keep_listed_users(m: &mut L1Map<Address, [u64; 4]>, set: &BTreeSet<Address>) {
    m.retain(|k, _| set.contains(k));
}

#[unsafe(no_mangle)]
pub fn drop_listed_users(m: &mut L1Map<Address, [u64; 4]>, set: &BTreeSet<Address>) {
    m.retain(|k, _| !set.contains(k));
}

#[repr(C)]
pub struct Counter {
    pub amount: u64,
    pub open: u32,
    pub other: u64,
}

#[unsafe(no_mangle)]
pub fn reset_amounts(m: &mut L1Map<[u64; 3], Counter>) {
    m.retain(|_, v| {
        v.amount = 0;
        v.open != 0
    });
}

/// BTreeSet::insert, kept as one out-of-line call.
#[inline(never)]
fn insert(s: &mut BTreeSet<Address>, k: Address) -> bool {
    s.insert(k)
}

#[unsafe(no_mangle)]
pub fn expire_into_set(m: &mut L1Map<Address, NaiveDateTime>, cutoff: &NaiveDateTime, gone: &mut BTreeSet<Address>) {
    m.retain(|k, t| {
        let user = *k;
        if *t < *cutoff {
            insert(gone, user);
            false
        } else {
            true
        }
    });
}

#[unsafe(no_mangle)]
pub fn drop_listed_ids(m: &mut L1Map<u64, [u64; 2]>, set: &BTreeSet<u64>) {
    m.retain(|k, _| !set.contains(k));
}

/// Stand-in body for 0x448b970: only its signature is evidence.
#[inline(never)]
fn is_default(v: &[u64; 8], user: Address, asset: u64, ctx: &u64) -> bool {
    v[2] == 0 && v[6] == 0 && user[0] as u64 == asset && *ctx == v[1]
}

#[unsafe(no_mangle)]
pub fn drop_default_entries(m: &mut L1Map<u64, [u64; 8]>, user: &Address, ctx: &u64) {
    m.retain(|k, v| !is_default(v, *user, *k, ctx));
}

#[unsafe(no_mangle)]
pub fn drop_listed_by_value(m: &mut L1Map<Address, [u64; 2]>, set: &BTreeSet<Address>) {
    let keep = |user: Address| !set.contains(&user);
    m.retain(|k, _| keep(*k));
}

#[unsafe(no_mangle)]
pub fn expire_at(m: &mut L1Map<Address, NaiveDateTime>, cutoff: &NaiveDateTime) {
    m.retain(|_, t| {
        if *cutoff >= *t {
            args::touch();
            false
        } else {
            true
        }
    });
}

#[unsafe(no_mangle)]
pub fn expire_after_300s(m: &mut L1Map<Address, NaiveDateTime>, now: &NaiveDateTime) {
    m.retain(|_, t| {
        if *now >= support::add_seconds(t, 300.0) {
            args::touch();
            false
        } else {
            true
        }
    });
}

/// A deadline check too large to inline; the deque body calls it once per row. Stand-in for the closures at
/// 0x24a8510, 0x24a7ef0, 0x57d3eb0 and 0x57d44d0, whose bodies are not compared.
#[unsafe(no_mangle)]
pub fn expire_by_closure(m: &mut VecDeque<(u64, NaiveDateTime)>, a: &NaiveDateTime, b: &NaiveDateTime, s: &f64,
                         n: &mut u64, max: &u64) {
    m.retain(|(k, t)| {
        if support::add_seconds(t, *s) >= *a && support::add_seconds(t, 60.0) >= *b {
            args::touch();
            if *n < *max {
                *n += 1;
                return false;
            }
            return *k == 0;
        }
        if support::add_seconds(t, 120.0) >= *b {
            return true;
        }
        support::add_seconds(t, 30.0) < *a
    });
}

/// 8-byte handle with drop glue, laid out like the channel sender of the #115 rows (stand-in).
pub struct Chan {
    pub senders: std::sync::atomic::AtomicUsize,
    pub rest: [u64; 70],
}
pub struct Tx(pub std::sync::Arc<Chan>);
impl Drop for Tx {
    fn drop(&mut self) {
        if self.0.senders.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) == 1 {
            unsafe { close(&self.0) }
        }
    }
}
unsafe extern "Rust" {
    fn close(c: &Chan);
}
pub struct Subscriber {
    pub tx: Tx,
    pub id: u64,
}

#[unsafe(no_mangle)]
pub fn drop_listed_subscribers(m: &mut L1Map<Address, Subscriber>, set: &BTreeSet<Address>) {
    let keep = |user: Address| !set.contains(&user);
    m.retain(|k, _| keep(*k));
}

pub struct Pending {
    pub memo: L1Map<u64, String>,
    pub at: NaiveDateTime,
}

#[unsafe(no_mangle)]
pub fn expire_pending(m: &mut L1Map<u64, Pending>, a: &NaiveDateTime, b: &NaiveDateTime, n: &mut u64, max: &u64) {
    m.retain(|k, p| {
        if support::add_seconds(&p.at, 0.2) >= *a && support::add_seconds(&p.at, 60.0) >= *b {
            args::touch();
            if *n < *max {
                *n += 1;
                return false;
            }
            return *k == 0;
        }
        if support::add_seconds(&p.at, 120.0) >= *b {
            return true;
        }
        support::add_seconds(&p.at, 30.0) < *a || matches!(p.memo, L1Map::Large(_))
    });
}

/// Layout stand-ins for the vote rows: a 0xb0-byte action key and a 0x80-byte tally with the time at +0x70.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Op {
    pub a: String,
    pub b: Vec<String>,
    pub c: Option<String>,
    pub d: Vec<(String, u64)>,
    pub e: String,
    pub f: [u64; 7],
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Act {
    D(String),
    Q(Address, bool),
    C(String, Address),
    P(String, bool),
    G(String, bool),
    O(Op),
    E { token: String, a: Address, b: Address, c: Address, d: Address },
}
pub struct VoteRow {
    pub name: String,
    pub n: u64,
}
pub struct Tally {
    pub memo: String,
    pub votes: L1Map<Address, VoteRow>,
    pub x: [u64; 2],
    pub seen: L1Map<u64, u64>,
    pub y: u64,
    pub at: NaiveDateTime,
    pub done: bool,
}
const _: () = assert!(std::mem::size_of::<Act>() == 0xb0);
use node115_alt_trading_action_deserialize::vote_global::ValidatorL1VoteAction;
/// The real vote action as map key. The order is a placeholder: retain never compares keys.
pub struct VAct(pub ValidatorL1VoteAction);
impl PartialEq for VAct { fn eq(&self, _: &Self) -> bool { true } }
impl Eq for VAct {}
impl PartialOrd for VAct { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for VAct { fn cmp(&self, _: &Self) -> std::cmp::Ordering { std::cmp::Ordering::Equal } }
const _: () = assert!(std::mem::size_of::<VAct>() == 0xb0);
/// Build device from RE-005-node115-wire-high-vote-drop: the vote and outcome drops are address-taken.
#[unsafe(no_mangle)]
pub fn keep_vote_drops() {
    use node115_alt_trading_action_deserialize::outcome::{OutcomeDeployOperation, SettleOutcomeArgs};
    std::hint::black_box(std::ptr::drop_in_place::<ValidatorL1VoteAction> as unsafe fn(*mut ValidatorL1VoteAction));
    std::hint::black_box(std::ptr::drop_in_place::<OutcomeDeployOperation> as unsafe fn(*mut OutcomeDeployOperation));
    type SettlementMap = BTreeMap<SettleOutcomeArgs, ()>;
    std::hint::black_box(std::ptr::drop_in_place::<SettlementMap> as unsafe fn(*mut SettlementMap));
}
const _: () = assert!(std::mem::size_of::<Tally>() == 0x80);
const _: () = assert!(std::mem::offset_of!(Tally, at) == 0x70);

/// A second capture that only dead code reads (a compiled-out log statement in the node, inferred).
pub struct Log(pub u64);
#[unsafe(no_mangle)]
pub fn expire_votes(m: &mut L1Map<VAct, Tally>, now: &NaiveDateTime, log: &Log) {
    m.retain(|_, v| {
        if *now > v.at {
            if v.done {
                args::touch();
                return false;
            }
            return *now < support::add_seconds(&v.at, 86400.0);
        }
        if false {
            std::hint::black_box(&log.0);
        }
        true
    });
}
