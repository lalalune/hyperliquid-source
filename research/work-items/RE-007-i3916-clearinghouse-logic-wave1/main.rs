#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables, clippy::all)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::{NonZeroU8, NonZeroUsize};
use std::panic::Location;
use std::sync::LazyLock;

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> SmallMap<K, V> {
    #[inline]
    fn first(&self) -> Option<(&K, &V)> {
        match self {
            SmallMap::Small(vd) => vd.iter().next().map(|(k, v)| (k, v)),
            SmallMap::Large(bm) => bm.iter().next(),
        }
    }

    #[inline(always)]
    fn get_with(
        &self,
        k: &K,
        bsearch: fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>,
    ) -> Option<&V> {
        match self {
            SmallMap::Small(vd) => bsearch(vd, k)
                .ok()
                .and_then(|idx| vd.get(idx))
                .map(|(_, v)| v),
            SmallMap::Large(bm) => bm.get(k),
        }
    }
}

// ==================== 1. MarginTable::first_tier (0x38b4e20..0x38b4f7a, 346 B) ====================
#[repr(C)]
#[derive(Copy, Clone)]
pub struct MarginTier32 {
    pub f0: u64,
    pub f8: u64,
    pub maintenance_deduction: u64,
    pub max_leverage: NonZeroU8,
    pub _p: [u8; 7],
}

#[repr(C)]
pub struct MarginTableRef<'a> {
    pub description: &'a str,
    pub tiers: &'a SmallMap<u64, MarginTier32>,
    pub extra: u64,
}

#[inline(never)]
pub fn risk_mt_first_tier_346<'a>(table: &MarginTableRef<'a>) -> &'a MarginTier32 {
    table.tiers.first().unwrap().1
}

// ==================== SpotClearinghouse types ====================
#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct Balance24 {
    pub total: u64,
    pub hold: u64,
    pub entry_ntl: u64,
}

#[repr(C)]
pub struct SpotUserState {
    pub balances: SmallMap<usize, Balance24>,
}

impl SpotUserState {
    #[inline(always)]
    fn balance(&self, token: usize) -> Balance24 {
        self.balances
            .get_with(&token, vd_bsearch_bal24)
            .copied()
            .unwrap_or_default()
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub _p0: [u8; 0x10],
    pub spot_universe: Vec<stubs::SpotPair32>,
    pub _p1: [u8; 0x370 - 0x28],
    pub user_states: u64,
}

static EMPTY_SPOT_USER: LazyLock<SpotUserState> = LazyLock::new(|| SpotUserState {
    balances: SmallMap::Small(VecDeque::new()),
});

#[inline(never)]
fn get_spot_user_state<'a>(us: &'a u64, user: &[u8; 20]) -> Option<&'a SpotUserState> {
    black_box((us, user));
    black_box(None)
}

#[inline(never)]
pub fn vd_bsearch_bal24(vd: &VecDeque<(usize, Balance24)>, k: &usize) -> Result<usize, usize> {
    let mut i = 0;
    while i < vd.len() {
        if vd[i].0 == *k {
            return Ok(i);
        }
        i += 1;
    }
    Err(i)
}

// ==================== 2. SpotClearinghouse::user_spot_entry_ntl (0x3c118e0..0x3c11a62, 386 B) ====================
#[inline(never)]
pub fn risk_spot_entry_ntl_386(
    sc: &SpotClearinghouse,
    spot_idx: usize,
    user: &[u8; 20],
) -> Option<u64> {
    let base_token = sc.spot_universe[spot_idx].tokens[0];
    let us = get_spot_user_state(&sc.user_states, user).unwrap_or(&EMPTY_SPOT_USER);
    Some(us.balance(base_token).entry_ntl)
}

// ==================== 3. SpotClearinghouse::check_user_spot_balance (0x3c0f570..0x3c0f662, 242 B) ====================
#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct PairBal16 {
    pub total: u64,
    pub bytes: [u8; 8],
}

#[inline(never)]
pub fn token_pair_balance(tokens: [usize; 2], us: &SpotUserState) -> PairBal16 {
    black_box((tokens, us));
    black_box(PairBal16::default())
}

#[inline(never)]
pub fn risk_spot_check_min_bal_242(
    sc: &SpotClearinghouse,
    user: &[u8; 20],
    spot_idx: usize,
    min_amount: u64,
    enabled: bool,
) -> bool {
    if !enabled {
        return false;
    }
    let pair = &sc.spot_universe[spot_idx];
    let base = pair.tokens[0];
    let us = get_spot_user_state(&sc.user_states, user).unwrap_or(&EMPTY_SPOT_USER);
    let bal = token_pair_balance(pair.tokens, us);
    let scaled = stubs::scale_wei(bal.total, base, &sc.spot_universe);
    min_amount >= scaled
}

// ==================== Clearinghouse PositionMap types ====================
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum LeverageU32 {
    Cross(u32),
    Isolated { leverage: u32, raw_usd: i64 },
}

#[derive(Copy, Clone)]
#[repr(C)]
pub struct Position64 {
    pub leverage: LeverageU32,
    pub szi: i64,
    pub _p1: [u64; 3],
    pub field_30: u64,
    pub _p2: u64,
}

#[repr(usize)]
#[derive(Copy, Clone)]
pub enum Idx11 {
    I0 = 0,
    I1 = 1,
    I2 = 2,
    I3 = 3,
    I4 = 4,
    I5 = 5,
    I6 = 6,
    I7 = 7,
    I8 = 8,
    I9 = 9,
    I10 = 10,
}

#[repr(C)]
pub struct BTreeRoot24 {
    pub node: Option<NonZeroUsize>,
    pub height: usize,
    pub len: usize,
}

#[repr(C)]
pub struct PosLeafNode {
    pub vals: [Position64; 11],
}

static DUMMY_LEAF: PosLeafNode = PosLeafNode {
    vals: [Position64 {
        leverage: LeverageU32::Cross(1),
        szi: 0,
        _p1: [0; 3],
        field_30: 0,
        _p2: 0,
    }; 11],
};

#[repr(C)]
pub struct SearchResult32<'a> {
    pub tag: u32,
    pub node: &'a PosLeafNode,
    pub _h: usize,
    pub idx: Idx11,
}

#[inline(never)]
pub fn btree_search_pos64<'a>(
    root: NonZeroUsize,
    height: usize,
    key: &usize,
) -> SearchResult32<'a> {
    SearchResult32 {
        tag: if height == root.get() && *key == 1 { 0 } else { 1 },
        node: &DUMMY_LEAF,
        _h: height,
        idx: Idx11::I0,
    }
}

pub enum SmallMapPos {
    Small(VecDeque<(usize, Position64)>),
    Large(BTreeRoot24),
}

#[inline(never)]
pub fn vd_bsearch_pos64(vd: &VecDeque<(usize, Position64)>, k: &usize) -> Result<usize, usize> {
    let mut i = 0;
    while i < vd.len() {
        if vd[i].0 == *k {
            return Ok(i);
        }
        i += 1;
    }
    Err(i)
}

impl SmallMapPos {
    #[inline(always)]
    fn get_pos(&self, k: &usize) -> Option<&Position64> {
        match self {
            SmallMapPos::Small(vd) => vd_bsearch_pos64(vd, k)
                .ok()
                .and_then(|idx| vd.get(idx))
                .map(|(_, v)| v),
            SmallMapPos::Large(bt) => {
                let root = bt.node?;
                let sr = btree_search_pos64(root, bt.height, k);
                if sr.tag == 1 {
                    None
                } else {
                    Some(&sr.node.vals[sr.idx as usize])
                }
            }
        }
    }
}

#[repr(C)]
pub struct UserPositions {
    pub positions: SmallMapPos,
}

impl UserPositions {
    #[inline(always)]
    fn get(&self, asset: usize) -> Option<&Position64> {
        self.positions.get_pos(&asset)
    }
}

#[repr(C)]
pub struct ChUserStates {
    pub _p0: [u8; 0x60],
    pub user_states: u64,
    pub _p1: [u8; 0x148 - 0x68],
    pub oracle: u64,
}

static EMPTY_USER_POS: LazyLock<UserPositions> = LazyLock::new(|| UserPositions {
    positions: SmallMapPos::Small(VecDeque::new()),
});

#[inline(never)]
fn get_user_positions<'a>(us: &'a u64, user: &[u8; 20]) -> Option<&'a UserPositions> {
    black_box((us, user));
    black_box(None)
}

// ==================== 4 & 5. Clearinghouse::user_position_szi (0x446bcd0 & 0x44895f0, 2x 253 B) ====================
#[inline(never)]
pub fn risk_ch_user_pos_szi_253(ch: &ChUserStates, user: &[u8; 20], asset: usize) -> i64 {
    let up = get_user_positions(&ch.user_states, user).unwrap_or(&EMPTY_USER_POS);
    up.get(asset).map_or(0, |p| p.szi)
}

// ==================== 6. Clearinghouse::user_position_field30 (0x448a370..0x448a475, 261 B) ====================
#[inline(never)]
pub fn risk_ch_user_pos_field30_261(
    ch: &ChUserStates,
    asset: usize,
    user: &[u8; 20],
) -> Option<u64> {
    let up = get_user_positions(&ch.user_states, user).unwrap_or(&EMPTY_USER_POS);
    up.get(asset).map(|p| p.field_30)
}

// ==================== 7. Clearinghouse::user_available_margin_cross (0x4479470..0x4479585, 277 B) ====================
#[inline(never)]
pub fn risk_ch_avail_margin_cross_277(
    ch: &ChUserStates,
    user: &[u8; 20],
    req: u8,
    flag1: bool,
) -> i64 {
    let up = get_user_positions(&ch.user_states, user).unwrap_or(&EMPTY_USER_POS);
    let summary = stubs::account_margin_summary(
        up as *const UserPositions as *const (),
        0,
        req,
        flag1,
        &ch.oracle,
        ch as *const ChUserStates as *const (),
    );
    let margin = i64::try_from(summary.total_margin_used)
        .expect("1234567890123456789012345678901234567890123");
    match summary.account_value.checked_sub(margin) {
        Some(v) => v,
        None => {
            stubs::alert_overflow(0, Location::caller());
            summary.account_value.saturating_sub(margin)
        }
    }
}

// ==================== 8. Clearinghouse 13-byte literal tail helper (0x4483100..0x4483111, 17 B) ====================
#[inline(never)]
pub fn tail_str_helper_local(a: u64, b: u64, s: &str) -> u64 {
    black_box((a, b, s));
    black_box(0)
}

#[inline(never)]
pub fn risk_ch_lit13_17(a: u64, b: u64) -> u64 {
    tail_str_helper_local(a, b, "1234567890123")
}

fn main() {
    black_box(risk_mt_first_tier_346 as for<'a, 'b> fn(&'b MarginTableRef<'a>) -> &'a MarginTier32);
    black_box(risk_spot_entry_ntl_386 as fn(&SpotClearinghouse, usize, &[u8; 20]) -> Option<u64>);
    black_box(risk_spot_check_min_bal_242 as fn(&SpotClearinghouse, &[u8; 20], usize, u64, bool) -> bool);
    black_box(risk_ch_user_pos_szi_253 as fn(&ChUserStates, &[u8; 20], usize) -> i64);
    black_box(risk_ch_user_pos_field30_261 as fn(&ChUserStates, usize, &[u8; 20]) -> Option<u64>);
    black_box(risk_ch_avail_margin_cross_277 as fn(&ChUserStates, &[u8; 20], u8, bool) -> i64);
    black_box(risk_ch_lit13_17 as fn(u64, u64) -> u64);
    black_box(vd_bsearch_bal24 as fn(&VecDeque<(usize, Balance24)>, &usize) -> Result<usize, usize>);
    black_box(vd_bsearch_pos64 as fn(&VecDeque<(usize, Position64)>, &usize) -> Result<usize, usize>);
    black_box(btree_search_pos64 as fn(NonZeroUsize, usize, &usize) -> SearchResult32<'static>);
    black_box(token_pair_balance as fn([usize; 2], &SpotUserState) -> PairBal16);
    black_box(tail_str_helper_local as fn(u64, u64, &str) -> u64);
}
