//! `l1/src/exchange/impl_abstraction.rs`: runs an action of an account whose collateral is shared between DEXs.
use crate::limits::{check_rate, count};
use crate::locus::*;
use crate::state::*;
use base_l1::{L1Err, User};
use std::hint::black_box;

/// Stand-in body: opaque uses, enough of them that the closure stays a function.
macro_rules! body { ($($e:expr);*) => { $( if black_box(false) { panic!() } black_box($e); )* } }

/// How an action of an account is run.
enum Route {
    /// The action alone.
    Direct,
    /// The collateral of a HIP-3 DEX is taken from the main DEX for the action.
    FromMain(usize),
    /// Unified account and portfolio margin.
    Shared,
}

/// The two wrappers differ in what is done before an action of a shared account.
macro_rules! wrapper { ($(#[$doc:meta])* $name:ident<$t:ident>, $out:ty, |$s:ident, $u:ident| $admit:expr) => {
    $(#[$doc])*
    #[inline(never)]
    #[track_caller]
    fn $name<$t, F: FnOnce(&mut Self) -> $out>(&mut self, $u: User, asset: Asset, kind: &Kind, f: F) -> $out {
        let dex = asset.dex();
        let class = self.locus.row($u).class;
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
        match route { Route::Direct => f(self), Route::FromMain(dex) => self.from_main(&$u, dex, f), Route::Shared => { { let $s = &mut *self; $admit; }
                let token = self.token(asset);
                self.prepared(&$u, token, asset.place(), kind, class, f) } }
    }
} }

impl Exchange {
    fn moves_collateral(&self) -> bool { self.dex_abstraction == Switch::On }
    /// Collateral token of an action.
    fn token(&self, asset: Asset) -> u64 {
        match asset {
            Asset::Dex(dex) => self.locus.dexs.get(dex).a[11],
            Asset::Token(token) => token,
        }
    }

    wrapper! {
        /// The action is limited: its account has a rate check first, whose error is returned.
        with_abstraction<R>, Result<R, L1Err>, |s, user| check_rate(user, s)?
    }
    wrapper! {
        /// The action is only counted.
        with_abstraction_counted<T>, T, |s, user| count(user, s)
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
    /// 0x2c3a010 (packet RE-010-node115-abstraction-perp-order): the same closure behind the limited wrapper, a control.
    #[inline]
    pub fn place_perp(&mut self, user: User, asset: Asset, kind: &Kind, words: OrderWords, extra: OrderExtra, perp: &usize, who: &User) -> Result<Result<Placed, L1Err>, L1Err> {
        self.with_abstraction(user, asset, kind, move |s: &mut Self| {
            let (words, extra) = (words, extra);
            body!(&words; &extra; perp; who; &mut *s; &words.1; perp; who; &mut *s; &extra; &words.0; perp; who; &mut *s; &words; &extra; perp; who);
            black_box(Ok(Err(L1Err::NoDex)))
        })
    }
    /// 0x2c3c2b0; the closure stands for 0x2c3cf30, whose body is not modelled.
    #[inline]
    pub fn place_perp_counted(&mut self, user: User, asset: Asset, kind: &Kind, words: OrderWords, extra: OrderExtra, perp: &usize, who: &User) -> Result<Placed, L1Err> {
        self.with_abstraction_counted(user, asset, kind, move |s: &mut Self| {
            let (words, extra) = (words, extra);
            body!(&extra; &words; perp; who; &mut *s; &words.1; perp; who; &mut *s; &extra; &words.0; perp; who; &mut *s; &words; &extra; who; perp);
            black_box(Err(L1Err::NoDex))
        })
    }
}
/// 0x2c3f5e0, not modelled.
#[inline(never)]
pub fn transfer(user: &User, action: &VaultTransfer, s: &mut Exchange) -> Result<(), L1Err> { if black_box(false) { panic!() } black_box((user, action, s)); black_box(Ok(())) }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
