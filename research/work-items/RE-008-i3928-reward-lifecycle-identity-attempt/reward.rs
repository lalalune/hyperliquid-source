//! CStaking reward distribution of node #115, 0x422abf0..0x422c320.
#![allow(dead_code, improper_ctypes)]
use base::{L1Map, l1_map};
use env::{MAP, Observer, create, record};
use std::sync::LazyLock;
use std::time::Instant;

pub mod jem {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
        fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
        fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
    }
    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }
    pub struct Jem;
    unsafe impl GlobalAlloc for Jem {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l.align(), l.size());
            unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
        }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
        #[inline]
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            let f = flags(l.align(), n);
            unsafe { if f == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, f) } }
        }
    }
    #[global_allocator]
    static A: Jem = Jem;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { day: std::num::NonZeroI32, seconds: u32, nanos: u32 }

#[repr(C)]
pub struct CodeLine { file: &'static str, line: u32 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Wei(u64);
impl std::ops::Add for Wei {
    type Output = Wei;
    #[inline]
    fn add(self, rhs: Wei) -> Wei {
        match self.0.checked_add(rhs.0) {
            Some(x) => Wei(x),
            None => {
                unsafe { report(0, &CodeLine { file: "l1/src/qtys/mod.rs", line: 835 }) };
                Wei(self.0.saturating_add(rhs.0))
            }
        }
    }
}
impl std::ops::Sub for Wei {
    type Output = Wei;
    #[inline]
    fn sub(self, rhs: Wei) -> Wei {
        match self.0.checked_sub(rhs.0) {
            Some(x) => Wei(x),
            None => {
                unsafe { report(0, &CodeLine { file: "l1/src/qtys/impl_wei.rs", line: 6 }) };
                Wei(0)
            }
        }
    }
}
impl std::ops::AddAssign for Wei { #[inline] fn add_assign(&mut self, rhs: Wei) { *self = *self + rhs; } }
impl std::ops::SubAssign for Wei { #[inline] fn sub_assign(&mut self, rhs: Wei) { *self = *self - rhs; } }
impl Wei {
    #[inline]
    fn from_f64(x: f64) -> Wei {
        Wei(base::finite_clamp(x, 0.0, u64::MAX as f64) as u64)
    }
    #[inline]
    fn scaled(self, f: f64) -> Wei {
        if (0.0..=1.01).contains(&f) { Wei::from_f64(f * self.0 as f64) } else { Wei(0) }
    }
}

#[repr(u16)]
pub enum Error { Text(String) = 0, Pair(String, String) = 1, List(Vec<String>) = 2, Bytes(Vec<u8>) = 3, Box(Box<[String; 3]>) = 4, Reserve = 0xc3, Last = 0x1a1 }

pub struct EpochMinStake { current: Wei, epoch_min: Wei, last_epoch: u64 }
pub struct Row72(pub [u64; 9]);
pub struct History { rows: L1Map<u64, Row72>, anchor: u64 }
#[repr(C)]
pub struct Profile { a: [u64; 6], commission_bps: u64, b: [u64; 4] }
pub struct Delegations { rows: L1Map<Address, EpochMinStake>, x: u64 }
#[derive(Default)]
pub struct Balance { wei: Wei, locked_until: Option<Time> }

#[repr(C)]
pub struct CStaking {
    a: [u64; 9],
    history: History,        // 0x48
    b: [u64; 2],
    round: u64,              // 0x80
    reserve: Option<Wei>,    // 0x88
    tracker: [u64; 7],       // 0x98
    profiles: L1Map<Address, Profile>, // 0xd0
    c: [u64; 4],
    delegations: L1Map<Address, Delegations>, // 0x110
    d: [u64; 27],
    staged: L1Map<Address, Wei>,       // 0x208
    balances: L1Map<Address, Balance>, // 0x228
}
const _: () = assert!(std::mem::offset_of!(CStaking, staged) == 0x208 && std::mem::offset_of!(CStaking, profiles) == 0xd0
    && std::mem::offset_of!(CStaking, delegations) == 0x110 && std::mem::offset_of!(CStaking, reserve) == 0x88);

#[repr(C)]
pub struct Context { a: [u64; 12], now: Time }
pub struct Row { amount: Wei, user: Address, validator: Address, flag: bool }
pub type Totals = L1Map<(Address, bool), Wei>;

unsafe extern "Rust" {
    fn report(severity: u8, at: &CodeLine);
    fn x_row(h: &History, round: u64) -> Option<(&u64, &Row72)>;
    fn x_delegate(state: &mut CStaking, chain: u8, ctx: &Context, rows: Vec<Row>) -> Totals;
}
mod callees {
    use super::*;
    impl History {
        #[inline(never)]
        pub(crate) fn row(&self, round: u64) -> Option<(&u64, &Row72)> { unsafe { x_row(self, round) } }
    }
    impl CStaking {
        #[inline(never)]
        pub(crate) fn delegate_rewards(&mut self, chain: u8, ctx: &Context, rows: Vec<Row>) -> Totals { unsafe { x_delegate(self, chain, ctx, rows) } }
    }
    pub(crate) fn checked_sum(iter: impl Iterator<Item = Wei>) -> Option<Wei> {
        let mut sum = 0u64;
        for x in iter { sum = sum.checked_add(x.0)?; }
        Some(Wei(sum))
    }
}

static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());
#[inline]
fn cached_arguments() -> &'static str { &ARGUMENTS }

impl Delegations {
    #[inline]
    fn stakes(&self, epoch: u64) -> impl Iterator<Item = (Address, Wei)> {
        self.rows.iter().map(move |(u, s)| (*u, if epoch == s.last_epoch { s.epoch_min } else { s.current }))
    }
}

/// Take `part` from `from` and give what was really there to `to`.
#[inline]
fn transfer(from: &mut Wei, to: &mut Wei, part: Wei) {
    let before = *from;
    *from -= part;
    *to += before - *from;
}

impl CStaking {
    #[inline]
    fn fund_reserve(&mut self, amount: Wei) -> Result<(), Error> {
        match &mut self.reserve {
            Some(r) => match r.0.checked_add(amount.0) {
                Some(x) => r.0 = x,
                None => return Err(Error::Reserve),
            },
            None => self.reserve = Some(amount),
        }
        Ok(())
    }
    #[unsafe(no_mangle)]
    pub fn distribute_step(&mut self, guard: BucketDecision, now: &Time, chain: u8, ctx: &Context) -> Option<Option<Totals>> {
        guard.run(|| {
        let Some((&epoch, _)) = self.history.row(self.round) else {
            self.staged = L1Map::default();
            return None;
        };
        let Some(reserve) = &mut self.reserve else { return None };
        let _ = cached_arguments();
        let start = Instant::now();
        let mut rows = Vec::new();
        let mut left_over = Wei(0);
        for (validator, staged) in std::mem::take(&mut self.staged) {
            let mut pool = staged;
            'pay: {
                let Some(profile) = self.profiles.get(&validator) else { break 'pay };
                let commission = pool.scaled(profile.commission_bps as f64 * 1e-4);
                transfer(&mut pool, &mut self.balances.entry(validator).or_default().wei, commission);
                if commission != Wei(0) {
                    rows.push(Row { amount: commission, user: validator, validator, flag: false });
                }
                let Some(delegations) = self.delegations.get(&{ validator }) else { break 'pay };
                let Some(total) = callees::checked_sum(delegations.stakes(epoch).map(|(_, w)| w)) else { break 'pay };
                if total == Wei(0) { break 'pay; }
                let whole = pool;
                for (user, stake) in delegations.stakes(epoch) {
                    let mut amount = whole.scaled(stake.0 as f64 / total.0 as f64);
                    transfer(&mut pool, &mut self.balances.entry(user).or_default().wei, amount);
                    if let Some(b) = self.balances.get_mut(&user) {
                        if b.locked_until.is_some_and(|end| *now < end) {
                            let bonus = Wei(amount.0 / 2);
                            transfer(reserve, &mut self.balances.entry(user).or_default().wei, bonus);
                            amount += bonus;
                        } else {
                            b.locked_until = None;
                        }
                    }
                    if amount != Wei(0) {
                        rows.push(Row { amount, user, validator, flag: true });
                    }
                }
            }
            left_over += pool;
        }
        if let Err(_e) = self.fund_reserve(left_over) {}
        let totals = self.delegate_rewards(chain, ctx, rows);
        let _ = start.elapsed();
        let _ = cached_arguments();
        Some(totals)
        })
    }
}

#[must_use]
pub struct BucketDecision<'a> { name: &'a str, threshold: f64, secondary: f64, due: bool }
impl BucketDecision<'_> {
    #[inline(never)]
    pub fn run<R>(self, work: impl FnOnce() -> R) -> Option<R> {
        if !self.due { return None; }
        let start = Instant::now();
        let out = work();
        let elapsed = start.elapsed().as_secs_f64();
        let seconds = if elapsed.is_finite() { elapsed } else { 0.0 };
        {
            let mut map = MAP.lock();
            let observer = map.entry(self.name.to_owned()).or_insert_with(|| make_observer(&self.name, &self.threshold, &self.secondary));
            record(observer, 1, seconds);
        }
        Some(out)
    }
}
#[inline(always)]
fn make_observer(name: &&str, threshold: &f64, secondary: &f64) -> Observer {
    let mut o = create(0, *threshold, &format!("bucket_guard/{}", *name));
    o.secondary = Some(*secondary);
    o.limit = 10;
    o
}
/// Second callers. Build device.
pub mod users {
    use super::*;
    #[inline(never)] pub fn sum2(d: &Delegations) -> Option<Wei> { callees::checked_sum(d.stakes(7).map(|(_, w)| w)) }
    #[inline(never)] pub fn od(m: l1_map::Entry<Address, Balance>) { m.or_default().wei = Wei(1); }
    #[inline(never)] pub fn en(m: &mut L1Map<Address, Balance>, k: Address) { *m.entry(k).or_default() = Balance::default(); }
    #[inline(never)] pub fn gm<'a>(m: &'a mut L1Map<Address, Balance>, k: &Address) -> Option<&'a mut Balance> { m.get_mut(k) }
    #[inline(never)] pub fn er(e: Error) { drop(e) }
    #[inline(never)] pub fn r(g: BucketDecision) -> bool { g.run(|| ()).is_some() }
    use std::collections::{BTreeMap, VecDeque, btree_map};
    #[inline(never)] pub fn a(t: &VecDeque<(Address, Profile)>, k: &Address) -> Result<usize, usize> { t.binary_search_by(|(x, _)| x.cmp(k)) }
    #[inline(never)] pub fn b(t: &VecDeque<(Address, Delegations)>, k: &Address) -> Result<usize, usize> { t.binary_search_by(|(x, _)| x.cmp(k)) }
    #[inline(never)] pub fn c(t: &VecDeque<(Address, Balance)>, k: &Address) -> Result<usize, usize> { t.binary_search_by(|(x, _)| x.cmp(k)) }
    #[inline(never)] pub fn d<'a>(t: &mut btree_map::Iter<'a, Address, EpochMinStake>) -> Option<(&'a Address, &'a EpochMinStake)> { t.next() }
    #[inline(never)] pub fn e(t: BTreeMap<Address, Wei>) { drop(t) }
}
pub fn retain() {
    use std::hint::black_box as b;
    b(CStaking::distribute_step as *const ()); b(users::sum2 as *const ()); b(users::gm as *const ()); b(users::er as *const ()); b(users::od as *const ()); b(users::en as *const ()); b(users::r as *const ()); b(users::a as *const ()); b(users::b as *const ()); b(users::c as *const ()); b(users::d as *const ()); b(users::e as *const ());
}
