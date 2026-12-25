//! Clean-room rebuild of the Hyperliquidity seed function of node #115 (0x38bc000). MIT.
//! Callees are stand-ins with the same signatures. See ../README.md.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;
macro_rules! heavy { ($x:expr) => { unsafe { let x = $x as u64; opaque(x, 1); opaque(x, 2); opaque(x, 3); opaque(x, 4); opaque(x, 5); opaque(x, 6); opaque(x, 7); opaque(x, 8); opaque(x, 9); opaque(x, 10);
    opaque(x, 11); opaque(x, 12); opaque(x, 13); opaque(x, 14); opaque(x, 15); opaque(x, 16); opaque(x, 17); opaque(x, 18); opaque(x, 19); opaque(x, 20) } }; }
mod error;
use error::Error;
mod alloc_shim {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    unsafe impl GlobalAlloc for Jem {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { _rjem_mallocx(l.size(), 0) } }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(p, l.size(), 0) } }
    }
}
unsafe extern "Rust" {
    fn cached_arguments() -> &'static str;
    fn checked_sz_to_wei(m: &SpotMeta, token: usize, sz: u64) -> Option<u64>;
    fn argument_summary() -> String;
    fn opaque(a: u64, b: u64);
}
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| unsafe { argument_summary() });
#[inline(always)]
fn args_inline() { let _: &str = &ARGUMENTS; }
#[inline(always)]
fn args() { black_box_free(unsafe { cached_arguments() }); }
#[inline(always)]
fn black_box_free(_: &str) {}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
type Search<K, V> = fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>;
impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn get(&self, k: &K, search: Search<K, V>) -> Option<&V> {
        match self {
            L1Map::Small(ring) => search(ring, k).ok().and_then(|i| ring.get(i)).map(|(_, v)| v),
            L1Map::Large(tree) => tree.get(k),
        }
    }
    #[inline(always)]
    fn contains_key(&self, k: &K, search: Search<K, V>) -> bool {
        match self {
            L1Map::Small(ring) => search(ring, k).is_ok(),
            L1Map::Large(tree) => tree.contains_key(k),
        }
    }
}
#[derive(Copy, Clone, Default)]
pub struct TokenBalance { pub total: u64, pub hold: u64, pub entry_ntl: u64 }
pub struct SpotUserState { pub balances: L1Map<usize, TokenBalance>, pub rest: [u64; 6] }
impl Default for SpotUserState {
    #[inline(never)]
    fn default() -> Self { black_box(Self { balances: L1Map::Large(BTreeMap::new()), rest: [0; 6] }) }
}
static EMPTY_USER_STATE: LazyLock<SpotUserState> = LazyLock::new(SpotUserState::default);
#[inline(never)]
fn user_state<'a>(map: &'a u64, user: &[u8; 20]) -> Option<&'a SpotUserState> { black_box((map, user)); black_box(None) }
#[inline(never)]
fn ring_balance(ring: &VecDeque<(usize, TokenBalance)>, k: &usize) -> Result<usize, usize> { ring.binary_search_by(|(key, _)| key.cmp(k)) }
#[inline(never)]
fn ring_range(ring: &VecDeque<(usize, Option<Range>)>, k: &usize) -> Result<usize, usize> { ring.binary_search_by(|(key, _)| key.cmp(k)) }
fn supply_get<'a>(m: &'a L1Map<usize, u64>, k: &usize) -> Option<&'a u64> { heavy!(*k); black_box((m, k)); black_box(None) }

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u64; 2],
    pub meta: SpotMeta,
    pub user_states: u64,
    pub mid: [u64; 0x33],
    pub max_supply: L1Map<usize, u64>,
}
const _: () = assert!(std::mem::offset_of!(SpotClearinghouse, user_states) == 0x370);
const _: () = assert!(std::mem::offset_of!(SpotClearinghouse, max_supply) == 0x510);
const _: () = assert!(size_of::<TokenInfo>() == 0x158);
#[repr(C)]
pub struct Context { pub head: [u64; 0x21], pub word: u64 }

pub struct Range { pub levels: Vec<(Option<u64>, NonZeroU64)>, pub sz: u64 }
pub struct Hyperliquidity { pub spot_to_range: L1Map<usize, Option<Range>>, pub guard: [u64; 2] }
pub struct Seed { pub start_px: u64, pub spot: usize, pub sz: u64, pub levels: usize, pub seeded: usize, pub cap: u64 }

mod spot { use super::*;
impl SpotClearinghouse {
    pub fn spot_user_state(&self, user: [u8; 20]) -> &SpotUserState {
        user_state(&self.user_states, &user).unwrap_or(&EMPTY_USER_STATE)
    }
}
impl SpotUserState {
    pub fn balance(&self, token: usize) -> TokenBalance { self.balances.get(&token, ring_balance).copied().unwrap_or_default() }
}
}
mod meta { use super::*;
#[repr(C)]
pub struct SpotInfo { pub tokens: [usize; 2], pub x: u64, pub y: u64 }
#[repr(C)]
pub struct TokenInfo { pub pad: [u64; 6], pub name: String, pub rest: [u64; 34] }
#[repr(C)]
pub struct SpotMeta { pub spot_infos: Vec<SpotInfo>, pub token_infos: Vec<TokenInfo>, pub rest: [u64; 0x66] }
impl SpotMeta {
    pub fn spot_info(&self, spot: usize) -> &SpotInfo { &self.spot_infos[spot] }
    pub fn token(&self, token: usize) -> &TokenInfo { self.token_infos.get(token).unwrap() }
}
}
pub use meta::*;
mod others { use super::*;
pub fn price_tick(m: &SpotMeta, spot: usize, px: NonZeroU64) -> NonZeroU64 { heavy!(px.get()); black_box((m, spot, px)).2 }
pub fn market_cap(supply: u64, token: usize, px: NonZeroU64, m: &SpotMeta) -> Option<u64> { heavy!(supply); black_box((supply, token, px, m)); black_box(None) }
pub fn insert(m: &mut L1Map<usize, Option<Range>>, k: usize, v: Option<Range>) -> Option<Option<Range>> {
    heavy!(k);
    match m { L1Map::Large(t) => t.insert(k, v), L1Map::Small(r) => { r.push_back((k, v)); None } }
}
}
use others::*;
impl From<&'static str> for Error { #[inline] fn from(m: &'static str) -> Error { Error::Text(m) } }
#[inline]
fn text<T: Into<Error>>(m: T) -> Error { m.into() }
impl Range {
    fn first_px(&self) -> NonZeroU64 { self.levels.first().unwrap().1 }
    fn last_px(&self) -> NonZeroU64 { self.levels.last().unwrap().1 }
}
fn ladder(spot: usize, start_px: u64, sz: u64, n: usize, m: &SpotMeta) -> Range {
    heavy!(sz);
    let mut v = black_box(Vec::new());
    v.push((None, price_tick(m, spot, NonZeroU64::new(start_px | 1).unwrap())));
    for _ in 0..n { v.push((None, black_box(NonZeroU64::MIN))); }
    Range { levels: v, sz }
}
/// Same constructor marked cold. The target does not show this hint; see the README.
#[cold]
#[inline(always)]
fn cold_text(m: &'static str) -> Error { Error::Text(m) }
const MAX: u64 = u64::MAX / 10;
/// Checked product that also refuses anything above a tenth of the `u64` range.
fn checked_product(a: u64, b: u64) -> Option<u64> {
    let x = a.checked_mul(b)?;
    if x > MAX { None } else { Some(x) }
}
#[inline(always)]
fn to_u64(v: f64) -> u64 {
    let x = if !v.is_finite() { 0.0 } else if v < 0.0 || v > u64::MAX as f64 { v.clamp(0.0, u64::MAX as f64) } else { v };
    x as u64
}
#[inline(always)]
fn levels_iter(v: &Vec<(Option<u64>, NonZeroU64)>, n: usize) -> impl Iterator<Item = &(Option<u64>, NonZeroU64)> { v.iter().take(n) }
impl Hyperliquidity {
    fn plan(&self, s: &Seed, ch: &SpotClearinghouse) -> Result<(Option<Range>, u64), Error> {
        let spot = s.spot; let (start_px, sz) = (s.start_px, s.sz); let levels = s.levels; let seeded = s.seeded; let cap = s.cap;
        if levels > 4000 { return Err(text("too many Hyperliquidity orders")); }
        let Some(unseeded) = levels.checked_sub(seeded) else { return Err(text("cannot seed more levels than exist")); };
        if self.spot_to_range.contains_key(&spot, ring_range) {
            args_inline();
            return Err(text("Hyperliquidity already exists"));
        }
        let meta = &ch.meta;
        let info = meta.spot_info(spot); let quote = info.tokens[1]; let token = info.tokens[0];
        let TokenBalance { total, hold, .. } = ch.spot_user_state([u8::MAX; 20]).balance(token);
        if total == 0 && levels == 0 { return Ok((None, 0)); }
        if hold != 0 { return Err(text("Hyperliquidity already has token hold")); }
        if quote != 0 { args(); return Err(text("quote token must be USDC for Hyperliquidity")); }
        let Some(max_supply) = supply_get(&ch.max_supply, &token) else { args(); return Err(text("Hyperliquidity missing max supply")); };
        if levels < 10 { return Err(text("too few Hyperliquidity orders")); }
        let mut ratio = 1.0f64;
        for _ in 0..levels { ratio *= 1.003; }
        let ratio = to_u64(ratio.ceil());
        if sz.checked_mul(levels as u64).is_none_or(|x| x > MAX) || ratio > 1_000_000 {
            return Err(text("Hyperliquidity configuration invalid"));
        }
        let (px, a) = start_px.overflowing_mul(ratio);
        if a | (px > MAX) { return Err(text("Hyperliquidity configuration invalid")); }
        let (px, a) = sz.overflowing_mul(px);
        if a | (px > MAX) { return Err(text("Hyperliquidity configuration invalid")); }
        if sz == 0 { return Err(text("zero Hyperliquidity order size")); }
        let need = (unseeded as u64).checked_mul(sz).unwrap_or(u64::MAX);
        if unsafe { checked_sz_to_wei(meta, token, need) } != Some(total) {
            args();
            let _ = unsafe { checked_sz_to_wei(meta, token, need) };
            return Err(text("Hyperliquidity has incorrect balance"));
        }
        let range = ladder(spot, start_px, sz, levels, meta);
        let first = range.first_px();
        if checked_product(first.get(), sz).unwrap_or(u64::MAX) < 1_000_000 {
            return Err(text("Hyperliquidity starting order value must be at least 1 USDC"));
        }
        let last = range.last_px();
        if first == last { return Err(text("Hyperliquidity starting price too small")); }
        for (px, lo, hi) in [(last, 1_000_000_000u64, 100_000_000_000u64), (first, 0, 10_000_000)] {
            let in_band = |cap: u64| -> bool {
                let Some(lo_min) = lo.saturating_mul(700_000).checked_mul(100) else { return false };
                let Some(hi_max) = hi.saturating_mul(1_300_000).checked_mul(100) else { return false };
                let inside = cap >= lo_min && cap <= hi_max;
                args_inline();
                inside
            };
            if px.get() > 1_000_000_000_000_000 || px.get() % price_tick(meta, spot, px) != 0 {
                return Err(text("Hyperliquidity price is invalid"));
            }
            if !market_cap(*max_supply, token, px, meta).is_some_and(in_band) && meta.token(token).name != "HYPE" {
                return Err(cold_text("market cap must be in range [1B, 100B] USDC at Hyperliquidity end price and [0, 10M] USDC at Hyperliquidity start price"));
            }
        }
        let cost = || {
            let mut sum = 0u64;
            for (_, px) in levels_iter(&range.levels, seeded) {
                let c = px.get().checked_mul(sz)?;
                if c > i64::MAX as u64 - 1 { return None; }
                sum = sum.checked_add(c)?;
            }
            Some(sum)
        };
        match cost() {
            Some(cost) if cost <= cap => Ok((Some(range), cost)),
            _ => { args(); Err(text("insufficient usdc for seeding hyperliquidity")) }
        }
    }
    #[inline(never)]
    pub fn seed(&mut self, s: &Seed, ch: &SpotClearinghouse, cx: &mut Context) -> Result<u64, Error> {
        let (range, cost) = self.plan(s, ch)?;
        args_inline();
        cx.word = s.start_px;
        drop(insert(&mut self.spot_to_range, s.spot, range));
        Ok(cost)
    }
}
#[inline(never)]
pub fn retain() {
    black_box(Hyperliquidity::seed as *const ());
    black_box((ring_range as *const (), ring_balance as *const (), supply_get as *const (), user_state as *const (), insert as *const (), price_tick as *const (), market_cap as *const (), ladder as *const ()));
}
