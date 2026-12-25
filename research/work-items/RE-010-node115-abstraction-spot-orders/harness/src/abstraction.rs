//! `l1/src/exchange/impl_abstraction.rs`: a spot order of an account whose collateral is shared between DEXs.
use crate::limits::{check_rate, count};
use crate::locus::*;
use crate::state::*;
use base_l1::{L1Err, User};
use std::hint::black_box;

/// The order as the wrappers get it, 0xb8 bytes by reference to a copy: words +0, second part +0x48, two references.
#[repr(C)]
pub struct SpotOrder<'a> { pub words: OrderWords, pub extra: OrderExtra, pub who: &'a User, pub source: &'a bool }

/// How an action of an account is run.
enum Route {
    /// The action alone.
    Direct,
    /// The collateral of a HIP-3 DEX is brought there for the action: from the main DEX if its token is 0, else from the spot place.
    FromMain(usize),
    /// Unified account and portfolio margin.
    Shared,
}

/// The order between the two changes of the depth counter (+0x58 of the state). `late`: the two references of the order
/// are read after the counter is raised; `early`: before. The result is bound to `$r` without another temporary.
macro_rules! nested {
    (late $s:ident, $o:ident, $out:ident => $r:ident) => { $s.enter(); let (who, source) = ($o.who, $o.source); let $r = $out!(spot_order($o.words, *who, $o.extra, $s, *source)); $s.leave(); };
    (early $s:ident, $o:ident, $out:ident => $r:ident) => { let (who, source) = ($o.who, $o.source); $s.enter(); let $r = $out!(spot_order($o.words, *who, $o.extra, $s, *source)); $s.leave(); };
}
macro_rules! ok { ($e:expr) => { Ok($e) } }
macro_rules! plain { ($e:expr) => { $e } }
/// The two wrappers differ in what is done before an order of a shared account, in the result, and in `$at`.
macro_rules! wrapper { ($(#[$doc:meta])* $name:ident, $from_main:ident, $prepared:ident, $t:ty, $out:ident, $at:ident, |$s:ident, $u:ident| $admit:expr) => {
    $(#[$doc])*
    #[inline(never)]
    pub fn $name(&mut self, $u: User, asset: Asset, kind: &Kind, order: SpotOrder) -> $t {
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
        match route {
            Route::Direct => { nested!(late self, order, $out => r); r }
            Route::FromMain(dex) => self.$from_main(&$u, dex, order),
            Route::Shared => {
                { let $s = &mut *self; $admit; }
                let token = self.token(asset);
                self.$prepared(&$u, token, asset.place(), kind, class, order)
            }
        }
    }
    /// The collateral of a HIP-3 DEX is brought there (from the main DEX if its token is 0, else from the spot place) and what is left goes back.
    #[inline]
    fn $from_main(&mut self, user: &User, dex: usize, order: SpotOrder) -> $t {
        if dex == 0 { nested!(late self, order, $out => r); return r; }
        self.to_dex(user, dex);
        nested!($at self, order, $out => r);
        self.from_dex(user, dex);
        r
    }
    /// The collateral of the order's DEX is prepared, and settled afterwards.
    #[inline]
    fn $prepared(&mut self, user: &User, token: u64, at: Place, kind: &Kind, class: Class, order: SpotOrder) -> $t {
        self.locus.prepare(user, token, at, kind, class == Class::PortfolioMargin);
        nested!($at self, order, $out => r);
        if class == Class::PortfolioMargin { self.locus.refresh(user, token, at); } else { self.locus.give_back(user, token, at); }
        r
    }
} }

impl Exchange {
    wrapper! {
        /// 0x2c3b470. The order is limited: its account has a rate check first, whose error is returned.
        place_spot, from_main, prepared, Result<Result<SpotPlaced, L1Err>, L1Err>, ok, early, |s, user| check_rate(user, s)?
    }
    wrapper! {
        /// 0x2c3a5e0. The order is only counted.
        place_spot_counted, from_main_counted, prepared_counted, Result<SpotPlaced, L1Err>, plain, late, |s, user| count(user, s)
    }
    fn enter(&mut self) { self.locus.depth = self.locus.depth.saturating_add(1); }
    fn leave(&mut self) { self.locus.depth = self.locus.depth.saturating_sub(1); }
    fn moves_collateral(&self) -> bool { self.dex_abstraction == Switch::On }
    /// Collateral token of an action.
    fn token(&self, asset: Asset) -> u64 {
        match asset {
            Asset::Dex(dex) => self.locus.dexs.get(dex).a[11],
            Asset::Token(token) => token,
        }
    }
    /// Moves the whole balance; an error is dropped.
    fn move_all(&mut self, user: &User, token: u64, from: Place, to: Place) { if let Err(e) = self.locus.update(user, token, from, to, None) { drop(e); } }
    #[inline]
    fn to_dex(&mut self, user: &User, dex: usize) {
        let token = self.locus.dexs.at(dex).a[11];
        let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
        self.move_all(user, token, main, Place::Perp(dex));
    }
    #[inline]
    fn from_dex(&mut self, user: &User, dex: usize) {
        if self.moves_collateral() {
            let token = self.locus.dexs.at(dex).a[11];
            let main = if token == 0 { Place::Perp(0) } else { Place::Spot };
            self.move_all(user, token, Place::Perp(dex), main);
        }
    }
}
/// 0x22e8390, not modelled.
#[inline(never)]
pub fn spot_order(words: OrderWords, user: User, extra: OrderExtra, s: &mut Exchange, source: bool) -> Result<SpotPlaced, L1Err> { if black_box(false) { panic!() } black_box((&words, &user, &extra, s, source)); black_box(Err(L1Err::NoDex)) }
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
