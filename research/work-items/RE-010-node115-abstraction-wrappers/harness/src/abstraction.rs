//! `l1/src/exchange/impl_abstraction.rs`: runs an action of an account whose collateral is shared between DEXs.
use crate::locus::*;
use crate::state::*;
use base_l1::{L1Err, User};
use std::hint::black_box;

/// How an action of an account is run.
enum Route {
    /// The action alone.
    Direct,
    /// The collateral of a HIP-3 DEX is taken from the main DEX for the action.
    FromMain(usize),
    /// Unified account and portfolio margin.
    Shared,
}

impl Exchange {
    fn moves_collateral(&self) -> bool { self.dex_abstraction == Switch::On }
    /// Collateral token of an action.
    fn token(&self, asset: Asset) -> u64 {
        match asset {
            Asset::Dex(dex) => self.locus.dexs.get(dex).a[11],
            Asset::Token(token) => token,
        }
    }

    /// The callers pass a source location, so the function is `track_caller`; these instances do not read it.
    #[inline(never)]
    #[track_caller]
    fn with_abstraction<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(&mut self, user: User, asset: Asset, kind: &Kind, f: F) -> Result<R, L1Err> {
        let dex = asset.dex();
        let class = self.locus.row(user).class;
        let route = 'route: {
            let own = matches!(kind, Kind::B(_));
            if class == Class::PortfolioMargin {
                if self.locus.f7b8.0 & 1 != 0 { break 'route Route::Direct; }
            } else {
                if self.locus.f7b9.0 & 1 != 0 { break 'route Route::Direct; }
                match class {
                    Class::Default | Class::Disabled => break 'route Route::Direct,
                    Class::Zero => match (dex, self.moves_collateral()) {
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
            Route::FromMain(dex) => self.from_main(&user, dex, f),
            Route::Shared => {
                check_rate(user, self)?;
                let token = self.token(asset);
                self.prepared(&user, token, asset.place(), kind, class, f)
            }
        }
    }
    /// The collateral of a HIP-3 DEX is taken from the main DEX and what is left goes back.
    #[inline]
    fn from_main<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(&mut self, user: &User, dex: usize, f: F) -> Result<R, L1Err> {
        if dex == 0 { return f(self); }
        let token = self.locus.dexs.at(dex).a[11];
        let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
        if let Err(e) = self.locus.update(user, token, main, Place::Perp(dex), None) { drop(e); }
        let r = f(self);
        if self.moves_collateral() {
            let token = self.locus.dexs.at(dex).a[11];
            let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
            if let Err(e) = self.locus.update(user, token, Place::Perp(dex), main, None) { drop(e); }
        }
        r
    }
    #[inline]
    fn prepared<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(&mut self, user: &User, token: u64, at: Place, kind: &Kind, class: Class, f: F) -> Result<R, L1Err> {
        self.locus.prepare(user, token, at, kind, class == Class::PortfolioMargin);
        let r = f(self);
        if class == Class::PortfolioMargin {
            self.locus.refresh(user, token, at);
        } else {
            self.locus.give_back(user, token, at);
        }
        r
    }

    /// 0x2c39ab0, called by the vaultTransfer action (0x283c6b0).
    #[inline]
    pub fn vault_transfer(&mut self, user: User, asset: Asset, kind: &Kind, caller: &User, action: &VaultTransfer) -> Result<(), L1Err> { self.with_abstraction(user, asset, kind, |s: &mut Self| transfer(caller, action, s)) }
    /// 0x2c3bd50, called by the withdraw3 action (0x246cd10).
    #[inline]
    pub fn withdraw3(&mut self, user: User, asset: Asset, kind: &Kind, caller: &User, action: &Withdraw3) -> Result<(), L1Err> { self.with_abstraction(user, asset, kind, |s: &mut Self| withdraw(caller, action, s)) }
}
/// The two actions (0x2c3f5e0, 0x2c3edb0) are not modelled: only that they take the user, the action and the state.
#[inline(never)]
pub fn transfer(user: &User, action: &VaultTransfer, s: &mut Exchange) -> Result<(), L1Err> { if black_box(false) { panic!() } black_box((user, action, s)); black_box(Ok(())) }
#[inline(never)]
pub fn withdraw(user: &User, action: &Withdraw3, s: &mut Exchange) -> Result<(), L1Err> { if black_box(false) { panic!() } black_box((action, user, s, 3u8)); black_box(Ok(())) }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
