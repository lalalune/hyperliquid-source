//! Runs an action on the state with the balances of the account prepared for its class.
use crate::state::{Kind, Place, State};
use base::{Class, User, DEFAULT};
use l1err::L1Error;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum Asset { Dex(usize), Token(u64) }

impl<const GAP: usize> State<GAP> {
    #[inline(always)]
    fn class_of(&self, user: User) -> Class {
        self.accounts.get(&user).unwrap_or(&*DEFAULT).class
    }
    #[inline(always)]
    fn admit(&mut self, user: User) -> Result<(), L1Error> {
        let now = self.now;
        let counter = self.counters.entry(user).or_default();
        let limits = self.limits;
        let first = counter.first.record(&now, limits.p1, limits.l1);
        let second = counter.second.record(&now, limits.p2, limits.l2);
        if !(first | second) {
            return Err(L1Error::Limited);
        }
        counter.admitted = counter.admitted.saturating_add(1);
        self.limited = self.limited.saturating_add(1);
        Ok(())
    }
    #[inline(always)]
    fn with_asset<R, F: FnOnce(&mut Self) -> Result<R, L1Error>>(&mut self, user: User, asset: Asset, kind: &Kind, f: F) -> Result<R, L1Error> {
        let class = self.class_of(user);
        if class == Class::C4 {
            if self.allow_c4 & 1 != 0 {
                return f(self);
            }
        } else {
            if self.allow_all & 1 != 0 {
                return f(self);
            }
            // Read before the class test, as in the model of createVault (RE-001-i3925-vaults-create-vault).
            let skip = matches!(kind, Kind::B(_));
            'main: {
                match class {
                    Class::C0 | Class::C1 => {}
                    Class::C2 => {
                        if !skip && self.dex_mode {
                            if let Asset::Dex(dex) = asset {
                                return self.third(&user, dex, f);
                            }
                        }
                    }
                    _ => break 'main,
                }
                return f(self);
            }
        }
        self.admit(user)?;
        let (token, at) = match asset {
            Asset::Dex(dex) => (if dex == 0 { lookup::first(&self.dexs) } else { &self.dexs[dex] }.a[11], Place::Perp(dex)),
            Asset::Token(token) => (token, Place::Spot),
        };
        self.prepared(&user, token, at, kind, class, f)
    }
    #[inline]
    fn third<R, F: FnOnce(&mut Self) -> Result<R, L1Error>>(&mut self, user: &User, dex: usize, f: F) -> Result<R, L1Error> {
        if dex == 0 {
            return f(self);
        }
        let token = self.dexs[dex].a[11];
        self.update(user, token, Place::Spot, Place::Perp(dex), None).ok();
        f(self)
    }
    #[inline]
    fn prepared<R, F: FnOnce(&mut Self) -> Result<R, L1Error>>(&mut self, user: &User, token: u64, at: Place, kind: &Kind, class: Class, f: F) -> Result<R, L1Error> {
        self.prepare(user, token, at, kind, class == Class::C4);
        let r = f(self);
        if class == Class::C4 {
            self.refresh(user, token, at);
        } else {
            if let Err(e) = self.update(user, token, at, Place::Spot, None) {
                drop(e);
            }
        }
        r
    }
}

/// The function that is compared: one instance per closure and state layout. It is private and only called directly, therefore it does not
/// return its result pointer.
#[inline(never)]
fn with<const GAP: usize, R, F: FnOnce(&mut State<GAP>) -> Result<R, L1Error>>(state: &mut State<GAP>, user: User, kind: &Kind, f: F) -> Result<R, L1Error> {
    state.with_asset(user, Asset::Dex(0), kind, f)
}

/// A request that owns three buffers; the closure moves it.
#[repr(C)]
pub struct Request { a: [u64; 2], s1: String, s2: String, c: [u64; 2], s3: String }
macro_rules! work { ($s:ident $r:ident $($n:literal)*) => { $(black_box((&mut *$s, $r.a[0], $r.s1.as_ptr(), $r.s2.as_ptr(), $r.s3.len(), $r.c[1], $n as u64));)* } }
/// One action behind the wrapper. The body of the closure is a stand-in, large enough to stay a function of its own.
#[inline(never)]
pub fn one<const GAP: usize>(state: &mut State<GAP>, user: &User, kind: &Kind, req: Request) -> Result<(), L1Error> {
    with(state, *user, kind, move |s: &mut State<GAP>| {
        if black_box(false) { panic!() }
        work!(s req 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        work!(s req 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        drop(req);
        black_box(Ok(()))
    })
}
/// Varied arguments, so that the stand-ins keep their full signatures.
#[inline(never)]
pub fn vary<const GAP: usize>(s: &mut State<GAP>, u: &User, k: &Kind, a: Place, b: Place, c: Option<u64>) {
    s.prepare(u, 3, a, k, c.is_some());
    s.refresh(u, 4, a);
    s.update(u, 5, a, b, c).ok();
}
