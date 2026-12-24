//! createVault handler and the account-abstraction wrapper it calls. Names and roles are inferred;
//! offsets are the #115 state offsets of layout `l` (layout `l2` shifts everything after `spot` by 0xb70).
use crate::*;
/// Only `C` (tag 2 at row +0x18) is distinguished here.
pub enum Mode {
    A(u32),
    B(u32),
    C(u32),
}
#[repr(C)]
pub struct Vault {
    pub mode: Mode,
    pub rest: [u64; 22],
}

#[repr(C)]
pub struct Dex {
    pub a: [u64; 12],
    pub users: Users,
    pub z: [u64; (0x510 - 0xa8) / 8],
}

/// Padding fields are unread. Vec at +0x7c0, hybrid map at +0xa18.
#[repr(C)]
pub struct State {
    pub p0: [u64; 16],
    pub spot: Spot,
    pub p1: [[u64; 2]; crate::N],
    pub f7b8: Flag,
    pub f7b9: Flag,
    pub p2: [u8; 6],
    pub dexs: Vec<Dex>,
    pub p3: [u64; 0x240 / 8],
    pub vaults: L1Map<User, Vault>,
    pub p4: [u8; 0x42af - 0xa38],
    pub f42af: bool,
}

/// Forced and not read by this body (state word 0x64f01d8, `call_once_force`).
static FLAG: LazyLock<Vec<User>> = LazyLock::new(|| vec![User([black_box(1); 20])]);

pub struct Flag(pub u8);
#[derive(Clone, Copy)]
pub enum Asset {
    Dex(usize),
    Token(u64),
}
#[derive(Clone, Copy)]
pub enum Place {
    Spot,
    Perp(usize),
}
#[inline(never)]
pub fn dex_at(d: &Vec<Dex>, i: usize) -> &Dex {
    if black_box(false) {
        panic!()
    }
    &black_box(d)[i]
}
pub struct Done(pub User);
/// 0x2a84990 decodes the tag as `tag - 2` with 0 and 1 meaning the middle variant.
pub enum Kind {
    A,
    B(Option<(u64, u64)>),
    C,
}

impl State {
    /// 0x2bdd3b0 / 0x54a45a0 / 0x54a4cb0 (1,794 B each).
    pub fn create_vault(&mut self, user: User, req: CreateVault) -> Result<Done, L1Err> {
        self.dexs.first().ok_or(L1Err::NoDex).unwrap();
        let name = check_len(req.name.clone(), 100, || L1Err::NameTooLong)?;
        let vault = vault_address(&user, &req)?;
        let usd = check_amount(req.initial_usd)?;
        let fee = check_amount(req.max_usdc_fee.unwrap_or(0))?;
        if let Some(v) = self.vault(user) {
            return Err(if matches!(v.mode, Mode::C(_)) {
                L1Err::SubVaultLeader
            } else {
                L1Err::VaultUserExists
            });
        }
        let flag = false;
        LazyLock::force(&FLAG);
        if self.has_user_state(vault) {
            return Err(L1Err::UserHasState);
        }
        let kind = Kind::B(None);
        self.with(user, &kind, |s: &mut Self| {
            // Stand-in for 0x2c3d6a0: captures only, the real body is not reconstructed.
            let (req, name) = (req, name);
            bb!(&req; &name; &user; &vault; &usd; &fee; &flag; &mut *s; &req.name; &req.nonce; &req.description.0; &req.max_usdc_fee);
            bb!(&user; &vault; &usd; &fee; &flag; &mut *s; &req.name; &req.nonce; &req.description.0; &name.len(); &req.name.len());
            Ok(Done(vault))
        })
    }

    #[inline(never)]
    pub fn other(&self, u: User) -> usize {
        self.vaults.get(&u).map_or(3, |v| v.rest[1] as usize)
    }
    fn vault(&self, user: User) -> Option<&Vault> {
        self.vaults.get(&user)
    }

    fn has_user_state(&self, vault: User) -> bool {
        self.dexs.iter().any(|d| d.users.has(vault)) || self.spot.has_user_state(vault)
    }

    /// 0x2c3c800 (891 B).
    #[inline(never)]
    fn with<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(
        &mut self,
        user: User,
        kind: &Kind,
        f: F,
    ) -> Result<R, L1Err> {
        self.with_asset(user, Asset::Dex(0), kind, f)
    }

    #[inline(always)]
    fn with_asset<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(
        &mut self,
        user: User,
        asset: Asset,
        kind: &Kind,
        f: F,
    ) -> Result<R, L1Err> {
        let class = self.row(user).class;
        if class == Class::C4 {
            if self.f7b8.0 & 1 != 0 {
                return f(self);
            }
        } else {
            if self.f7b9.0 & 1 != 0 {
                return f(self);
            }
            // Read before the class test, and one shared exit: both are needed for the 0x2c3c941 block.
            let skip = matches!(kind, Kind::B(_));
            'main: {
                match class {
                    Class::C0 | Class::C1 => {}
                    Class::C2 => {
                        if !skip && self.f42af {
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
        check_rate(user, self)?;
        let (token, at) = match asset {
            Asset::Dex(dex) => (
                self.dexs.get(dex).ok_or(L1Err::NoDex).unwrap().a[11],
                Place::Perp(dex),
            ),
            Asset::Token(token) => (token, Place::Spot),
        };
        self.prepared(&user, token, at, kind, class, f)
    }

    #[inline]
    fn third<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(
        &mut self,
        user: &User,
        dex: usize,
        f: F,
    ) -> Result<R, L1Err> {
        if dex == 0 {
            return f(self);
        }
        let token = dex_at(&self.dexs, dex).a[11];
        let at = if token == 0 {
            Place::Perp(0)
        } else {
            Place::Spot
        };
        if let Err(e) = self.update(user, token, at, Place::Perp(dex), None) {
            drop(e);
        }
        let r = f(self);
        if self.f42af {
            let token = dex_at(&self.dexs, dex).a[11];
            let at = if token == 0 {
                Place::Perp(0)
            } else {
                Place::Spot
            };
            if let Err(e) = self.update(user, token, Place::Perp(dex), at, None) {
                drop(e);
            }
        }
        return r;
    }
    #[inline]
    fn prepared<R, F: FnOnce(&mut Self) -> Result<R, L1Err>>(
        &mut self,
        user: &User,
        token: u64,
        at: Place,
        kind: &Kind,
        class: Class,
        f: F,
    ) -> Result<R, L1Err> {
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
    // The functions below are opaque stand-ins; only their call shapes are modelled.
    #[inline(never)]
    fn row(&self, user: User) -> &Row {
        if black_box(false) {
            panic!()
        }
        black_box(&user);
        black_box(unsafe { &*(self as *const Self as *const Row) })
    }
    /// Harness only: varied arguments, so the stand-ins keep their full signatures.
    pub fn vary(&mut self, user: &User, k: &Kind, a: Place, b: Place, c: Option<u64>) {
        self.prepare(user, 3, a, k, c.is_some());
        self.refresh(user, 4, a);
        self.update(user, 5, a, b, c).ok();
    }
    #[inline(never)]
    fn prepare(&mut self, user: &User, id: u64, o: Place, kind: &Kind, c: bool) {
        if black_box(false) {
            panic!()
        }
        black_box((&mut *self, user, id, o, kind, c));
    }
    #[inline(never)]
    #[track_caller]
    fn refresh(&mut self, user: &User, id: u64, o: Place) {
        if black_box(false) {
            panic!()
        }
        black_box((&mut *self, user, id, o, std::panic::Location::caller()));
    }
    #[inline(never)]
    fn update(
        &mut self,
        user: &User,
        id: u64,
        o: Place,
        p: Place,
        q: Option<u64>,
    ) -> Result<User, L1Err> {
        if black_box(false) {
            panic!()
        }
        black_box((&mut *self, user, id, o, p, q));
        black_box(Err(L1Err::NoDex))
    }
}
#[inline(never)]
fn check_rate(user: User, s: &mut State) -> Result<(), L1Err> {
    if black_box(false) {
        panic!()
    }
    black_box((&user, s));
    black_box(Ok(()))
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    C0,
    C1,
    C2,
    C3,
    C4,
}
#[repr(C)]
pub struct Row {
    pub a: [u8; 0x3c],
    pub class: Class,
}
