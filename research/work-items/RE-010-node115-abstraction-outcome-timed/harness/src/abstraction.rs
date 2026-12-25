//! Runs an action on the state with the balances of the account prepared for its class. The routes are those of RE-010-node115-abstraction-outcome;
//! here the account lookup and the two-period rate check are inlined.
use crate::state::{Kind, Place, State, Switch};
use crate::outcome::settle;
use base::{Class, Status, User, DEFAULT};
use l1err::L1Error;

#[derive(Clone, Copy)]
pub enum Asset { Dex(usize), Token(u64) }
macro_rules! pad { ($t:ty) => { if size_of::<$t>() == 1 { panic!() } if size_of::<$t>() == 2 { panic!() } if size_of::<$t>() == 3 { panic!() } if size_of::<$t>() == 5 { panic!() } } }
/// The place of an asset, too long for the MIR inliner through checks that fold away: LLVM simplifies it before it inlines it.
fn place_of<T>(asset: Asset) -> Place { pad!(T); match asset { Asset::Dex(dex) => Place::Perp(dex), Asset::Token(_) => Place::Spot } }
impl Asset {
    #[inline]
    fn dex(self) -> Option<usize> { match self { Asset::Dex(dex) => Some(dex), Asset::Token(_) => None } }
}

/// How an action of an account is run.
enum Route {
    /// The action alone.
    Direct,
    /// The collateral of another DEX is brought there for the action: from the main DEX if its token is 0, else from the spot place.
    FromMain(usize),
    /// One balance for everything: the collateral of this token is prepared first.
    Shared(u64),
}

impl<const GAP: usize> State<GAP> {
    fn class_of(&self, user: User) -> Class {
        self.accounts.get(&user).unwrap_or(&*DEFAULT).class
    }
    fn admit(&mut self, user: User) -> Result<(), L1Error> {
        let now = self.now;
        let counter = self.counters.entry(user).or_default();
        let limits = self.limits;
        let first = counter.first.record(&now, limits.p1, limits.l1);
        let second = counter.second.record(&now, limits.p2, limits.l2);
        if !(first | second) { return Err(L1Error::Limited); }
        counter.admitted = counter.admitted.saturating_add(1);
        self.limited = self.limited.saturating_add(1);
        Ok(())
    }
    fn moves_collateral(&self) -> bool { self.dex_mode == Switch::On }
    fn token(&self, asset: Asset) -> u64 {
        match asset {
            Asset::Dex(dex) => lookup::get(&self.dexs, dex).a[11],
            Asset::Token(token) => token,
        }
    }

    #[inline(never)]
    #[track_caller]
    pub fn with_abstraction<R, F: FnOnce(&mut Self) -> Result<R, L1Error>>(&mut self, user: User, asset: Asset, kind: &Kind, f: F) -> Result<R, L1Error> {
        let dex = asset.dex();
        let class = self.class_of(user);
        let route = 'route: {
            let own = matches!(kind, Kind::B(_));
            if class == Class::C4 {
                if self.allow_c4 & 1 != 0 { break 'route Route::Direct; }
            } else {
                if self.allow_all & 1 != 0 { break 'route Route::Direct; }
                match class {
                    Class::C0 | Class::C1 => break 'route Route::Direct,
                    Class::C2 => match (dex, self.moves_collateral()) {
                        (Some(dex), true) if !own => break 'route Route::FromMain(dex),
                        _ => break 'route Route::Direct,
                    },
                    _ => {}
                }
            }
            self.admit(user)?;
            Route::Shared(self.token(asset))
        };
        self.go(route, &user, place_of::<(F, u64)>(asset), kind, class, f)
    }
    fn go<T, F: FnOnce(&mut Self) -> T>(&mut self, route: Route, user: &User, at: Place, kind: &Kind, class: Class, f: F) -> T {
        match route {
            Route::Direct => f(self),
            Route::FromMain(dex) => self.from_main(user, dex, f),
            Route::Shared(token) => self.prepared(user, token, at, kind, class, f),
        }
    }
    /// The collateral is taken from the main DEX (or from spot, if the token is not the first one), and what is left goes back.
    #[inline]
    fn from_main<T, F: FnOnce(&mut Self) -> T>(&mut self, user: &User, dex: usize, f: F) -> T {
        if dex == 0 { return f(self); }
        let token = lookup::at(&self.dexs, dex).a[11];
        let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
        if let Err(e) = self.update(user, token, main, Place::Perp(dex), None) { drop(e); }
        let r = f(self);
        if self.moves_collateral() {
            let token = lookup::at(&self.dexs, dex).a[11];
            let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
            if let Err(e) = self.update(user, token, Place::Perp(dex), main, None) { drop(e); }
        }
        r
    }
    #[inline]
    fn prepared<T, F: FnOnce(&mut Self) -> T>(&mut self, user: &User, token: u64, at: Place, kind: &Kind, class: Class, f: F) -> T {
        let all = class == Class::C4;
        self.prepare(user, token, at, kind, all);
        let r = f(self);
        if class == Class::C4 {
            self.refresh(user, token, at);
        } else {
            if let Err(e) = self.update(user, token, at, Place::Spot, None) { drop(e); }
        }
        r
    }
    /// Work nested in an action: counter at +0x58 of the state.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        self.depth = self.depth.saturating_add(1);
        let r = f(self);
        self.depth = self.depth.saturating_sub(1);
        r
    }
    /// 0x558d4c0, 0x5592650: splits an amount into the two sides of an outcome.
    #[inline]
    pub fn split_outcome(&mut self, user: User, asset: Asset, kind: &Kind, who: &User, id: &u64, amount: u64) -> Result<Result<(), Status>, L1Error> {
        self.with_abstraction(user, asset, kind, move |s: &mut Self| {
            s.nested(move |s| {
                let limits = &s.outcome_limits;
                let outcomes = &s.outcomes;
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
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
