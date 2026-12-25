#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use s1_deps::{L1Err, DEFAULT_USER_STATE, PerpDexs, Time12, UserAbstraction, UserRateLimiters, UserState};



use s1_deps::User;
#[derive(Clone, Copy)]
pub enum BalanceLoc { Spot, Perp(usize) }
#[derive(Clone, Copy)]
pub enum Asset { Dex(usize), Token(u64) }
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
    pub data: [u64; 24],
}
impl RateLimitersMap {
    #[inline(never)]
    pub fn entry(&mut self, user: &User) -> RlEntry<'_> {
        if black_box(false) { panic!() }
        black_box(user);
        RlEntry { ptr: &mut self.dummy, data: black_box([0; 7]) }
    }
}

/// Offset of the perp dex list: 0x1330 in the state of 0x558e030 and 0x558f390,
/// 0x7c0 (0xb70 less) in the state of 0x5590bb0 and 0x55931c0.
#[cfg(not(feature = "short"))]
const PERP_DEXS: usize = 0x1330;
#[cfg(feature = "short")]
const PERP_DEXS: usize = 0x7c0;

#[repr(C)]
pub struct State {
    pub pad0: [u8; 0x60],
    pub time: Time12,
    pub pad1: [u8; 0x728 - 0x6c],
    pub rl_a1: u64,
    pub rl_b1: u64,
    pub rl_a2: u64,
    pub rl_b2: u64,
    pub pad2: [u8; 0x7b8 - 0x748],
    pub disable_unified: u8,
    pub disable_pm: u8,
    pub pad3: [u8; PERP_DEXS - 0x7ba],
    pub perp_dexs: PerpDexs,
    pub pad4: [u8; 0x1a8 - 0x18],
    pub user_states: UserStatesMap,
    pub user_states_tail: [u8; 0x48 - 72],
    pub rate_limiters: RateLimitersMap,
    pub total_abs_ops: u64,
    pub pad5: [u8; 0x4e1f - 0x1620],
    pub dex_abs_enabled: Switch,
    pub pad6: [u8; 0x10],
}

#[inline(never)]
pub fn begin_fn(s: &mut State, user: &User, token: u64, loc: BalanceLoc, kind: &Kind, is_unified: bool) {
    if black_box(false) { panic!() }
    black_box((s, user, token, loc, kind, is_unified));
}
#[inline(never)]
pub fn end_fn(s: &mut State, user: &User, token: u64, loc: BalanceLoc) {
    if black_box(false) { panic!() }
    black_box((s, user, token, loc));
}
#[inline(never)]
pub fn transfer(s: &mut State, user: &User, token: u64, from: BalanceLoc, to: BalanceLoc, flag: Option<u64>) -> Result<u64, L1Err> {
    if black_box(false) { panic!() }
    black_box((s, user, token, from, to, flag));
    black_box(Ok(0))
}


#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Switch { Off, On }

enum Route { Direct, FromMain(usize), Shared }

impl Asset {
    #[inline]
    pub fn dex(self) -> Option<usize> { match self { Asset::Dex(d) => Some(d), Asset::Token(_) => None } }
}

impl State {
    fn moves_collateral(&self) -> bool { self.dex_abs_enabled == Switch::On }
    #[inline]
    fn row(&self, user: User) -> &UserState {
        self.user_states.get(&user).unwrap_or(&DEFAULT_USER_STATE)
    }

    #[inline]
    fn check_rate(&mut self, user: &User) -> Result<(), L1Err> {
        let t = self.time;
        let rl = self.rate_limiters.entry(user).or_default();
        let (a1, b1, a2, b2) = (self.rl_a1, self.rl_b1, self.rl_a2, self.rl_b2);
        let ok1 = rl.lim0.check(&t, a1, b1);
        let ok2 = rl.lim1.check(&t, a2, b2);
        if !(ok1 | ok2) {
            return Err(L1Err::Limited);
        }
        rl.count = rl.count.saturating_add(1);
        self.total_abs_ops = self.total_abs_ops.saturating_add(1);
        Ok(())
    }

    #[inline(never)]
    fn with_asset_nrl<F: FnOnce(&mut Self) -> Res>(
        &mut self,
        user: &User,
        asset: Asset,
        kind: &Kind,
        f: F,
    ) -> Res {
        let dex = asset.dex();
        let class = self.row(*user).abstraction;
        let route = 'route: {
            let own = matches!(kind, Kind::B(_));
            if class == UserAbstraction::UnifiedAccount {
                if self.disable_unified & 1 != 0 { break 'route Route::Direct; }
            } else {
                if self.disable_pm & 1 != 0 { break 'route Route::Direct; }
                match class {
                    UserAbstraction::Default | UserAbstraction::Disabled => break 'route Route::Direct,
                    UserAbstraction::DexAbstraction => match (dex, self.moves_collateral()) {
                        (Some(dex), true) if !own => break 'route Route::FromMain(dex),
                        _ => break 'route Route::Direct,
                    },
                    _ => {}
                }
            }
            Route::Shared
        };
        match route {
            Route::Direct => f(self),
            Route::FromMain(dex) => self.third(user, dex, f),
            Route::Shared => {
self.check_rate(user)?;
                let token = match asset {
                    Asset::Dex(dex) => self.perp_dexs.clearinghouse(dex).collateral_token,
                    Asset::Token(token) => token,
                };
                self.prepared(user, token, asset, kind, class, f)
            }
        }
    }

    fn give_back(&mut self, user: &User, dex: usize) {
        if self.moves_collateral() {
            let token = self.perp_dexs.get_ref(dex).collateral_token;
            let at = if token == 0 { BalanceLoc::Perp(0) } else { BalanceLoc::Spot };
            let out = transfer(self, user, token, BalanceLoc::Perp(dex), at, None);
            settle(out);
        }
    }
    #[inline]
    fn third<R, F: FnOnce(&mut Self) -> R>(
        &mut self,
        user: &User,
        dex: usize,
        f: F,
    ) -> R {
        if dex == 0 {
            return f(self);
        }
        let token = self.perp_dexs.get_ref(dex).collateral_token;
        let at = if token == 0 { BalanceLoc::Perp(0) } else { BalanceLoc::Spot };
        try_transfer(self, user, token, at, BalanceLoc::Perp(dex));
        let r = f(self);
        self.give_back(user, dex);
        r
    }

    #[inline]
    fn prepared<R, F: FnOnce(&mut Self) -> R>(
        &mut self,
        user: &User,
        token: u64,
        asset: Asset,
        kind: &Kind,
        class: UserAbstraction,
        f: F,
    ) -> R {
        let at = match asset {
            Asset::Dex(dex) => BalanceLoc::Perp(dex),
            Asset::Token(_) => BalanceLoc::Spot,
        };
        begin_fn(self, user, token, at, kind, class == UserAbstraction::UnifiedAccount);
        let r = f(self);
        if class == UserAbstraction::UnifiedAccount {
            end_fn(self, user, token, at);
        } else {
            if let Err(e) = transfer(self, user, token, at, BalanceLoc::Spot, None) {
                drop(e);
            }
        }
        r
    }

    #[inline(never)]
    pub fn withdraw(&mut self, user: &User, asset: Asset, kind: &Kind, who: &User, action: &[u64; 7]) -> Res {
        let f = |s: &mut State| withdraw(who, action, s);
        address_taken(&f);
        self.with_asset_nrl(user, asset, kind, f)
    }
    #[inline(never)]
    pub fn vault_transfer(&mut self, user: &User, asset: Asset, kind: &Kind, who: &User, action: &[u64; 7]) -> Res {
        let f = |s: &mut State| vault_transfer(who, action, s);
        address_taken(&f);
        self.with_asset_nrl(user, asset, kind, f)
    }
}
pub type Res = Result<(), L1Err>;
/// Build device: the wrapper's address is used, so that LLVM keeps its arguments as they are.
fn address_taken<F: FnOnce(&mut State) -> Res>(_: &F) {
    black_box(State::with_asset_nrl::<F> as *const ());
}
/// Stand-in for the withdraw3 handler (0x5597a60 for the long layout).
#[inline(never)]
fn withdraw(user: &User, action: &[u64; 7], s: &mut State) -> Res {
    if black_box(false) { panic!() }
    black_box((action, user, s, 3u8));
    black_box(Ok(()))
}
/// Stand-in for the vaultTransfer handler.
#[inline(never)]
fn vault_transfer(user: &User, action: &[u64; 7], s: &mut State) -> Res {
    if black_box(false) { panic!() }
    black_box((action, user, s, 4u8));
    black_box(Ok(()))
}

#[inline(never)]
pub fn keep_ool(e1: L1Err, e2: L1Err, e3: L1Err) {
    drop(e1); drop(e2); drop(e3);
}

fn main() {
    black_box(s1_deps::discard as fn(_));
    black_box(State::withdraw as *const ());
    black_box(State::vault_transfer as *const ());
    black_box(keep_ool as *const ());
    black_box(begin_fn as *const ());
    black_box(end_fn as *const ());
    black_box(transfer as *const ());
}
fn try_transfer(s: &mut State, user: &User, token: u64, from: BalanceLoc, to: BalanceLoc) {
    if let Err(e) = transfer(s, user, token, from, to, None) {
        drop(e);
    }
}


/// Drops the error of a transfer whose failure does not stop the action.
#[inline]
fn settle(r: Result<u64, L1Err>) {
    if let Err(e) = r {
        drop(e);
    }
}
