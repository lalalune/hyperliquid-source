//! Hyperliquidity ensure-orders gate (node #115 0x2d1d600, 0x5185200, 0x5185480).
//! The user-state lookup, ring search and the ensure-orders work are opaque
//! stand-ins for separately registered callees; only the gate body is compared.
use guardenv::{MAP, Observer, create, record};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;
use chrono::NaiveDateTime;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "timed.rs"]
mod timed;
use timed::{BucketDecision, BucketObserver};
impl BucketObserver for Observer {
    #[inline(always)]
    fn create(threshold: f64, name: &str) -> Self {
        create(0, threshold, name)
    }
    #[inline(always)]
    fn configure(mut self, secondary: f64, limit: u64) -> Self {
        self.data.secondary = Some(secondary);
        Self { data: self.data, tail: self.tail, limit }
    }
    #[inline(always)]
    fn record(&mut self, count: u64, seconds: f64) {
        record(self, count, seconds);
    }
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn get(&self, k: &K, search: fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>) -> Option<&V> {
        match self {
            L1Map::Small(ring) => search(ring, k).ok().and_then(|i| ring.get(i)).map(|(_, v)| v),
            L1Map::Large(tree) => tree.get(k),
        }
    }
}
#[derive(Copy, Clone, Default)]
pub struct TokenBalance {
    pub total: u64,
    pub hold: u64,
    pub entry_ntl: u64,
}
pub struct SpotUserState {
    pub balances: L1Map<usize, TokenBalance>,
    pub rest: [u64; 6],
}
impl Default for SpotUserState {
    #[inline(never)]
    fn default() -> Self {
        black_box(Self { balances: L1Map::Large(BTreeMap::new()), rest: [0; 6] })
    }
}
static EMPTY_USER_STATE: LazyLock<SpotUserState> = LazyLock::new(SpotUserState::default);

#[inline(never)]
fn user_state<'a>(map: &'a u64, user: &[u8; 20]) -> Option<&'a SpotUserState> {
    black_box((map, user));
    black_box(None)
}
#[inline(never)]
fn ring_search(ring: &VecDeque<(usize, TokenBalance)>, k: &usize) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(k))
}

#[repr(C)]
pub struct Ctx {
    pub head: [u32; 0x18],
    pub time: NaiveDateTime,
    pub mid: [u32; 0xe1],
    pub user_states: u64,
}
impl Ctx {
    #[inline]
    fn spot_user_state(&self, user: [u8; 20]) -> &SpotUserState {
        user_state(&self.user_states, &user).unwrap_or(&EMPTY_USER_STATE)
    }
}
impl SpotUserState {
    #[inline]
    fn balance(&self, token: usize) -> Option<&TokenBalance> {
        self.balances.get(&token, ring_search)
    }
}
pub struct BucketGuard {
    pub bucket_millis: NonZeroU64,
    pub last_bucket: u64,
}
impl BucketGuard {
    #[inline]
    fn decide<'a>(&mut self, now: &NaiveDateTime, name: &'a str, threshold: f64, secondary: f64) -> BucketDecision<'a> {
        let ms = now.and_utc().timestamp_millis().max(0) as u64;
        let bucket = ms / self.bucket_millis;
        let due = if bucket > self.last_bucket {
            self.last_bucket = bucket;
            true
        } else {
            false
        };
        BucketDecision { name, due, threshold, secondary }
    }
}
pub struct Hyperliquidity {
    pub spot_to_range: L1Map<u64, [u64; 3]>,
    pub ensure_order_bucket_guard: BucketGuard,
}
pub struct Exchange(pub u64);
pub struct Book(pub u64);
impl Hyperliquidity {
    #[inline(never)]
    fn ensure_orders_work(&mut self, a: &Exchange, ctx: &Ctx, b: &Book) {
        black_box((self, a, ctx, b));
    }
    #[inline(never)]
    pub fn ensure_orders(&mut self, a: &Exchange, ctx: &Ctx, b: &Book, force: bool) {
        let _usdc = ctx.spot_user_state([u8::MAX; 20]).balance(0);
        if force {
            self.ensure_orders_work(a, ctx, b);
            return;
        }
        let decision = self.ensure_order_bucket_guard.decide(&ctx.time, "hyperliquidity_ensure_orders", 0.03, 0.05);
        decision.run(move || self.ensure_orders_work(a, ctx, b), || MAP.lock());
    }
}
const _: () = assert!(std::mem::offset_of!(Ctx, time) == 0x60);
const _: () = assert!(std::mem::offset_of!(Ctx, user_states) == 0x3f0);
pub fn retain() {
    black_box(Hyperliquidity::ensure_orders as *const ());
}
