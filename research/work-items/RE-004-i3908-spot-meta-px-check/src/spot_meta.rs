#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u16)]
#[derive(Debug)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn std::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn std::any::Any + Send>) = 6,
    Msg7(String) = 7,
    List8(Vec<String>) = 8,
    Dyn9(Box<dyn std::any::Any + Send>) = 9,
    Msg10(String) = 10,
    List11(Vec<String>) = 11,
    Dyn12(Box<dyn std::any::Any + Send>) = 12,
    Msg13(String) = 13,
    List14(Vec<String>) = 14,
    Dyn15(Box<dyn std::any::Any + Send>) = 15,
    Msg16(String) = 16,
    List17(Vec<String>) = 17,
    Dyn18(Box<dyn std::any::Any + Send>) = 18,
    Msg19(String) = 19,
    List20(Vec<String>) = 20,
    Dyn21(Box<dyn std::any::Any + Send>) = 21,
    Msg22(String) = 22,
    List23(Vec<String>) = 23,
    Dyn24(Box<dyn std::any::Any + Send>) = 24,
    Blocked = 0x1d,
    ZeroSize = 0x62,
    UnknownAssetName(String) = 0x68,
    NoLimit = 0x6a,
    OverLimit = 0x6b,
    UnknownSpot = 0x75,
    UnknownTokenId = 0xfa,
    Flagged = 0x103,
    Pairs { text: String, pairs: Vec<(u64, u64)> } = 0x105,
    Static(&'static str) = 0xee,
    ZeroAmount = 0x172,
    CannotSpend = 0x18f,
    TokenRefused = 0x192,
    Mode(u8) = 0x193,
    TokenClosed = 0x195,
    Slippage(f64) = 0x63,
    PxTooHigh = 0x100,
    Last = 0x1a1,
}


#[derive(Default)]
#[repr(C)]
pub struct Outcome { pub a: [u64; 3], pub tok0: u64, pub b: [u64; 3], pub tok1: u64, pub c: [u64; 10] }
#[derive(Default, Clone, Copy)]
pub struct Slot { pub key: u64, pub rest: [u64; 3] }
pub struct Ctx;
#[repr(C)]
pub struct Meta {
    pub pad0: [u64; 2],
    pub universe: Vec<Slot>,
    pub pad1: [u64; 6],
    pub ids: IndexMap<u64, u64>,
    pub pad2: [u64; 9],
    pub outcomes: IndexMap<u64, Outcome>,
    pub pad3: [u64; 28],
    pub closed: BTreeSet<u64>,
}

#[inline]
fn within(max: f64, px: u64, ref_px: u64) -> bool {
    let r = px as f64 / ref_px as f64 - 1.0;
    max > r.abs() || (max < 1.0 && r > 0.0 && 1.0 / (1.0 - max) - 1.0 >= r)
}

impl Meta {
    // Line-pinned: the bounds check below must sit at line 590 of l1/src/spot_meta.rs, the
    // core::panic::Location that node 115 records for it (0x6476678). These comment lines only move it.























































































































































































































































































































































































































































































































    #[inline(never)]
    pub fn check_px(&self, idx: usize, _ctx: &Ctx, max: f64, px: u64, ref_px: u64) -> Result<(), L1Err> {
        let tokens = &self.universe;
        let key = tokens[idx].key;
        'ok: {
            let open = 'o: {
                if self.closed.contains(&key) { break 'o false; }
                if let Some(&id) = self.ids.get(&key) {
                    if self.outcomes.get(&id).is_none() { break 'o false; }
                    if px > 99_999_000 { return Err(L1Err::PxTooHigh); }
                    break 'ok;
                }
                true
            };
            if !open { return Err(L1Err::TokenClosed); }
            let r = px as f64 / ref_px as f64 - 1.0;
            if max > r.abs() || (max < 1.0 && r > 0.0 && 1.0 / (1.0 - max) - 1.0 >= r) { break 'ok; }
            return Err(L1Err::Slippage(max * 100.0));
        }
        Ok(())
    }
}

fn exercise<K: Copy + Eq + std::hash::Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

fn main() {
    macro_rules! users {
        ($($payload:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $payload>::new()), black_box(&42u64));)* };
    }
    users!(Outcome, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]), [u64; 13]);
    let m = Meta { pad0: [0; 2], universe: black_box(vec![Slot::default()]), pad1: [0; 6], ids: IndexMap::new(), pad2: [0; 9],
                   outcomes: IndexMap::new(), pad3: [0; 28], closed: black_box(BTreeSet::new()) };
    let f: fn(&Meta, usize, &Ctx, f64, u64, u64) -> Result<(), L1Err> = Meta::check_px;
    let r = black_box(f)(&m, black_box(0), &Ctx, black_box(0.1), black_box(5), black_box(6));
    black_box(r.is_ok());
}
