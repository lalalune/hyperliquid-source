//! `l1/src/exchange/impl_abstraction.rs`: runs an action of an account whose collateral is shared between DEXs.
use crate::limits::check_rate;
use crate::locus::*;
use crate::outcome::settle;
use crate::state::*;
use base_l1::{L1Err, Plan, Status, User};
use std::hint::black_box;

/// How an action of an account is run. The collateral token is looked up before the action is moved anywhere.
enum Route {
    /// The action alone.
    Direct,
    /// The collateral of a HIP-3 DEX is taken from the main DEX for the action.
    FromMain(usize),
    /// Unified account and portfolio margin: the collateral of this token is prepared first.
    Shared(u64),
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
    /// The action of a shared account is limited: it has a rate check first, whose error is returned.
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
            check_rate(user, self)?;
            Route::Shared(self.token(asset))
        };
        self.go(route, &user, asset.place(), kind, class, f)
    }
    fn go<T, F: FnOnce(&mut Self) -> T>(&mut self, route: Route, user: &User, at: Place, kind: &Kind, class: Class, f: F) -> T {
        match route {
            Route::Direct => f(self),
            Route::FromMain(dex) => self.from_main(user, dex, f),
            Route::Shared(token) => self.prepared(user, token, at, kind, class, f),
        }
    }
    /// Moves the whole balance; an error is dropped.
    fn move_all(&mut self, user: &User, token: u64, from: Place, to: Place) { if let Err(e) = self.locus.update(user, token, from, to, None) { drop(e); } }
    /// The collateral of a HIP-3 DEX is taken from the main DEX and what is left goes back.
    #[inline]
    fn from_main<T, F: FnOnce(&mut Self) -> T>(&mut self, user: &User, dex: usize, f: F) -> T {
        if dex == 0 { return f(self); }
        let token = self.locus.dexs.at(dex).a[11];
        let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
        self.move_all(user, token, main, Place::Perp(dex));
        let r = f(self);
        if self.moves_collateral() {
            let token = self.locus.dexs.at(dex).a[11];
            let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
            self.move_all(user, token, Place::Perp(dex), main);
        }
        r
    }
    #[inline]
    fn prepared<T, F: FnOnce(&mut Self) -> T>(&mut self, user: &User, token: u64, at: Place, kind: &Kind, class: Class, f: F) -> T {
        self.locus.prepare(user, token, at, kind, class == Class::PortfolioMargin);
        let r = f(self);
        if class == Class::PortfolioMargin {
            self.locus.refresh(user, token, at);
        } else {
            self.locus.give_back(user, token, at);
        }
        r
    }
    /// 0x2c39ab0 (packet RE-010-node115-abstraction-wrappers): a control that the shared source still fits.
    #[inline]
    pub fn vault_transfer(&mut self, user: User, asset: Asset, kind: &Kind, caller: &User, action: &VaultTransfer) -> Result<(), L1Err> { self.with_abstraction(user, asset, kind, |s: &mut Self| transfer(caller, action, s)) }
    /// Work nested in an action: counter at +0x58 of the state.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        self.locus.depth = self.locus.depth.saturating_add(1);
        let r = f(self);
        self.locus.depth = self.locus.depth.saturating_sub(1);
        r
    }
    /// 0x2c39080: splits an amount into the two sides of an outcome.
    #[inline]
    pub fn split_outcome(&mut self, user: User, asset: Asset, kind: &Kind, who: &User, id: &u64, amount: u64) -> Result<Result<(), Status>, L1Err> {
        self.with_abstraction(user, asset, kind, move |s: &mut Self| {
            s.nested(move |s| {
                let limits = &s.locus.limits;
                let outcomes = &s.locus.outcomes;
                // The node writes this copy as 16 and 4 bytes in that order, a plain copy as 4 and 16.
                let user = User(who.0.map(|byte| byte));
                let id = *id;
                let request = outcomes.request(*who, id, amount, limits)?;
                let plan = outcomes.split_plan(request);
                Ok(settle(&user, s, plan))
            })
        })
    }
}
/// 0x2c25160, not modelled.
#[inline(never)]
pub fn apply(s: &mut Exchange, user: &User, plan: Plan) -> Result<(), Status> { if black_box(false) { panic!() } black_box((s, user, &plan)); black_box(Ok(())) }
/// 0x2c3f5e0, not modelled.
#[inline(never)]
pub fn transfer(user: &User, action: &VaultTransfer, s: &mut Exchange) -> Result<(), L1Err> { if black_box(false) { panic!() } black_box((user, action, s)); black_box(Ok(())) }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
