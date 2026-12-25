#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use s3_deps::{Clearinghouse, DEFAULT_USER_STATE, L1Err, PerpDexs, Time12, User, UserAbstraction, UserRateLimiters, UserState};


#[derive(Clone, Copy)]
pub enum BalanceLoc { Spot, Perp(usize) }
pub enum Kind { A, B(Option<(u64, u64)>), C }

#[repr(C)]
pub struct UserStatesMap { pub data: [u64; 9] }
impl UserStatesMap {
    #[inline(never)]
    pub fn get(&self, user: &User) -> Option<&UserState> {
        if black_box(false) { panic!() }
        black_box((self, user));
        black_box(None)
    }
}

#[repr(C)]
pub struct RlEntry<'a> {
    pub ptr: &'a mut UserRateLimiters,
    pub data: [u64; 7],
}
impl<'a> RlEntry<'a> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut UserRateLimiters {
        if black_box(false) { panic!() }
        black_box(self.data);
        self.ptr
    }
}

#[repr(C)]
pub struct RateLimitersMap {
    pub dummy: UserRateLimiters,
    pub data: [u64; 2],
}
impl RateLimitersMap {
    #[inline(never)]
    pub fn entry(&mut self, user: &User) -> RlEntry<'_> {
        if black_box(false) { panic!() }
        black_box(user);
        RlEntry { ptr: &mut self.dummy, data: black_box([0; 7]) }
    }
}

#[repr(C)]
pub struct State {
    pub pad0: [u8; 0x58],
    pub depth: u64,
    pub time: Time12,
    pub pad1: [u8; 0x728 - 0x6c],
    pub rl_a1: u64,
    pub rl_b1: u64,
    pub rl_a2: u64,
    pub rl_b2: u64,
    pub pad2: [u8; 0x7b8 - 0x748],
    pub disable_unified: u8,
    pub disable_pm: u8,
    pub pad3: [u8; 0x7c0 - 0x7ba],
    pub perp_dexs: PerpDexs,
    pub pad4: [u8; 0x968 - 0x7d8],
    pub user_states: UserStatesMap,
    pub user_states_tail: [u8; 0x9b0 - 0x968 - 72],
    pub rate_limiters: RateLimitersMap,
    pub pad_rl: [u8; 0xaa8 - 0x9b0 - 72],
    pub total_abs_ops: u64,
    pub pad5: [u8; 0x42af - 0xab0],
    pub dex_abs_enabled: bool,
    pub pad6: [u8; 0x10],
}

#[inline(never)]
pub fn begin_fn(s: &mut State, user: &User, token: u64, loc: BalanceLoc, kind: &Kind, is_unified: bool) {
    if black_box(false) { panic!() }
    black_box((s, user, token, loc, kind, is_unified));
}
static END_TAG: u64 = 0;
#[inline(never)]
pub fn end_fn(s: &mut State, user: &User, token: u64, loc: BalanceLoc, tag: &u64) {
    if black_box(false) { panic!() }
    black_box((s, user, token, loc, tag));
}
#[inline(never)]
pub fn check_rate_fn(mut user: User, s: &mut State) -> Result<(), L1Err> {
    if black_box(false) { panic!() }
    user[0] ^= 1;
    black_box((&mut user, s));
    black_box(Ok(()))
}
#[inline(never)]
pub fn transfer(s: &mut State, user: &User, token: u64, from: BalanceLoc, to: BalanceLoc, flag: Option<u64>) -> Result<u64, L1Err> {
    if black_box(false) { panic!() }
    black_box((s, user, token, from, to, flag));
    black_box(Ok(0))
}

impl State {
    #[inline(never)]
    fn row(&self, mut user: User) -> &UserState {
        if black_box(false) { panic!() }
        user[0] ^= 1;
        black_box((self, &mut user));
        black_box(&DEFAULT_USER_STATE)
    }

    #[inline(always)]
    fn with_perp_ch<R, F: FnOnce(&mut Clearinghouse) -> Result<R, L1Err>>(
        &mut self,
        user: &User,
        asset: usize,
        f: F,
    ) -> Result<R, L1Err> {
        let pdi = asset / 10_000;
        let kind = Kind::A;
        self.with_perp_inner(*user, user, pdi, asset, &kind, f)
    }
    #[inline(always)]
    fn with_perp_inner<R, F: FnOnce(&mut Clearinghouse) -> Result<R, L1Err>>(
        &mut self,
        u: User,
        user: &User,
        pdi: usize,
        asset: usize,
        kind: &Kind,
        f: F,
    ) -> Result<R, L1Err> {
        let class = self.row(u).abstraction;
        let is_ua = class == UserAbstraction::UnifiedAccount;
        let bypass = if is_ua {
            self.disable_unified & 1 != 0
        } else if self.disable_pm & 1 != 0 {
            true
        } else {
            match class {
                UserAbstraction::Default | UserAbstraction::Disabled => true,
                UserAbstraction::DexAbstraction => !self.dex_abs_enabled,
                _ => false,
            }
        };
        if bypass {
            self.depth = self.depth.saturating_add(1);
            let ch = self.perp_dexs.clearinghouse_mut_inl(pdi);
            let r = f(ch);
            self.depth = self.depth.saturating_sub(1);
            return r;
        }
        if class == UserAbstraction::DexAbstraction {
            return self.third(user, pdi, asset, f);
        }
        check_rate_fn(u, self)?;
        let token = self.perp_dexs.clearinghouse_inl(pdi).collateral_token;
        self.prepared(user, &u, pdi, token, kind, class, f)
    }

    #[inline]
    fn third<R, F: FnOnce(&mut Clearinghouse) -> Result<R, L1Err>>(
        &mut self,
        user: &User,
        pdi: usize,
        asset: usize,
        f: F,
    ) -> Result<R, L1Err> {
        if asset < 10_000 {
            self.depth = self.depth.saturating_add(1);
            let ch = self.perp_dexs.clearinghouse_mut_ool(pdi);
            let r = f(ch);
            self.depth = self.depth.saturating_sub(1);
            return r;
        }
        let token = self.perp_dexs.clearinghouse_ool(pdi).collateral_token;
        let from = if token == 0 { BalanceLoc::Perp(0) } else { BalanceLoc::Spot };
        if let Err(e) = transfer(self, user, token, from, BalanceLoc::Perp(pdi), None) {
            drop(e);
        }
        self.depth = self.depth.saturating_add(1);
        let ch = self.perp_dexs.clearinghouse_mut_ool(pdi);
        let r = f(ch);
        self.depth = self.depth.saturating_sub(1);
        match self.dex_abs_enabled {
            true => {
                let token2 = self.perp_dexs.clearinghouse_ool(pdi).collateral_token;
                let to = if token2 == 0 { BalanceLoc::Perp(0) } else { BalanceLoc::Spot };
                if let Err(e) = transfer(self, user, token2, BalanceLoc::Perp(pdi), to, None) {
                    drop(e);
                }
                r
            }
            false => r,
        }
    }

    #[inline]
    fn prepared<R, F: FnOnce(&mut Clearinghouse) -> Result<R, L1Err>>(
        &mut self,
        user: &User,
        u: &User,
        pdi: usize,
        token: u64,
        kind: &Kind,
        class: UserAbstraction,
        f: F,
    ) -> Result<R, L1Err> {
        begin_fn(self, user, token, BalanceLoc::Perp(pdi), kind, class == UserAbstraction::UnifiedAccount);
        self.depth = self.depth.saturating_add(1);
        let ch = self.perp_dexs.clearinghouse_mut_inl(pdi);
        let r = f(ch);
        self.depth = self.depth.saturating_sub(1);
        if class == UserAbstraction::UnifiedAccount {
            end_fn(self, u, token, BalanceLoc::Perp(pdi), &END_TAG);
        } else {
            if let Err(e) = transfer(self, user, token, BalanceLoc::Perp(pdi), BalanceLoc::Spot, None) {
                drop(e);
            }
        }
        r
    }

    #[inline(never)]
    pub fn shape3a_u64(&mut self, user: &User, asset: usize, arg: u64) -> Result<u64, L1Err> {
        self.with_perp_ch(user, asset, |ch| ch.modify_u64(*user, asset, arg))
    }

    #[inline(never)]
    pub fn shape3b_f64(&mut self, user: &User, asset: usize, arg: f64) -> Result<u64, L1Err> {
        self.with_perp_ch(user, asset, |ch| ch.modify_f64(*user, asset, arg))
    }

    #[inline(never)]
    pub fn shape3c_u32x2(&mut self, user: &User, asset: usize, a: bool, b: u32) -> Result<u64, L1Err> {
        self.with_perp_ch(user, asset, |ch| ch.modify_u32x2(*user, asset, a, b))
    }
}

fn main() {
    black_box(State::shape3a_u64 as *const ());
    black_box(State::shape3b_f64 as *const ());
    black_box(State::shape3c_u32x2 as *const ());
    black_box(begin_fn as *const ());
    black_box(end_fn as *const ());
    black_box(transfer as *const ());
}
