//! `l1/src/exchange/impl_abstraction.rs`: the wrapper for the actions of an account, here inlined into a lending
//! operation of the account.
use crate::limits::check_rate;
use crate::locus::*;
use crate::state::*;
use base_l1::{L1Err, User};
use std::hint::black_box;

/// Kinds 0 to 3 of a lending operation.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Op { A, B, C, D }
/// The operation (0x20 bytes): amount +0, token +0x10, kind +0x18.
#[repr(C)]
pub struct Lending { pub amount: [u64; 2], pub token: u64, pub kind: Op }
#[derive(Clone, Copy)]
pub struct Coin(pub u64);
/// How the action is run; an operation on a token has no case for the collateral of a HIP-3 DEX.
enum Route { Direct, Shared }
macro_rules! body { ($($e:expr);*) => { $( if black_box(false) { panic!() } black_box($e); )* } }

impl Exchange {
    /// Stands for the callers (0x29491d0, 0x2c0ba40, 0x2c74a70), in the same unit.
    #[inline(never)]
    pub fn lend(&mut self, user: &User, op: &Lending) -> Result<(), L1Err> { self.system_bole(*user, op) }
    /// 0x2c74e40
    #[inline(never)]
    fn system_bole(&mut self, user: User, op: &Lending) -> Result<(), L1Err> {
        let Lending { kind, token, amount } = *op;
        if self.locus.row(user).class == Class::PortfolioMargin && self.locus.f7b8.0 & 1 == 0 { return Err(L1Err::V393); }
        if !self.locus.admit(user, self.locus.time) { return Err(L1Err::V241(9)); }
        if !self.locus.reserves.contains(token) { return Err(L1Err::V241(0)); }
        let token = Coin(token);
        let account = self.account(user);
        if let Some(account) = account {
            match kind {
                Op::A | Op::C => return Err(L1Err::V21),
                Op::B | Op::D => {
                    // The hint gives this branch a weight, which the block order of the node needs. A build device.
                    if token.0 != 0 { std::hint::cold_path(); return Err(L1Err::V21); }
                    if !account.flag { return Err(L1Err::V21); }
                }
            }
        }
        let what = Kind::C;
        self.with_abstraction(&user, Asset::Token(token.0), &what, |s: &mut Self| {
            // 0x2c3e8b0, not modelled: only its captures and that it can unwind.
            body!(&user; &token; &kind; &amount; &mut *s; &user; &token; &kind; &amount; &mut *s; &user; &token; &kind; &amount; &mut *s; &user; &token; &kind; &amount; &mut *s);
            black_box(Err(L1Err::NoDex))
        })?;
        Ok(())
    }
    fn account(&self, user: User) -> Option<&SpotAccount> { self.locus.accounts.get(&user) }
    #[inline]
    fn with_abstraction<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(&mut self, user: &User, asset: Asset, kind: &Kind, f: F) -> Result<R, L1Err> {
        let me = *user;
        let class = self.locus.row(me).class;
        let direct = if class == Class::PortfolioMargin { self.locus.f7b8.0 == 1 } else { self.locus.f7b9.0 & 1 != 0 || (class as u8) < 3 };
        let route = if direct { Route::Direct } else { Route::Shared };
        match route {
            Route::Direct => f(self),
            Route::Shared => {
                check_rate(me, self)?;
                let token = self.token(asset);
                self.prepared(user, &me, token, asset.place(), kind, class, f)
            }
        }
    }
    /// The collateral is prepared, and settled afterwards.
    #[inline]
    fn prepared<T, F: FnOnce(&mut Self) -> T>(&mut self, user: &User, me: &User, token: u64, at: Place, kind: &Kind, class: Class, f: F) -> T {
        self.locus.prepare(user, token, at, kind, class == Class::PortfolioMargin);
        let r = f(self);
        if class == Class::PortfolioMargin { self.locus.refresh(me, token, at); } else { self.locus.moved(user, token, at, Place::Spot, None); }
        r
    }
    /// Collateral token of an action.
    fn token(&self, asset: Asset) -> u64 {
        match asset {
            Asset::Dex(dex) => self.locus.dexs.get(dex).a[11],
            Asset::Token(token) => token,
        }
    }
    /// Another user of the drop of an error in this codegen unit, so that it stays a function (0x2c94f00).
    #[inline(never)]
    pub fn discard(&mut self, e: L1Err) { drop(black_box(e)); black_box(&mut *self); }
}
pub fn weight() { let x = 1u8; fill1000!(x); fill1000!(x); }
