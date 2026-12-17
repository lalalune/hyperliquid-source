//! RE-010 #3924. Native ABI comparison for the second admission check.
//! Only the check itself is measured. All addresses are linked offline.
use indexmap::IndexMap;
use std::collections::BTreeSet;
pub mod keys;
use keys::{AdmissionKey as Key, Market};

#[derive(Clone, Copy, Default, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub [u8; 20]);

impl AsRef<[u8; 20]> for User {
    #[inline(always)]
    fn as_ref(&self) -> &[u8; 20] {
        &self.0
    }
}

impl PartialEq for User {
    fn eq(&self, other: &Self) -> bool {
        eq_lib::UserKeyEq::outer_eq(self, other)
    }
}

#[repr(C)]
pub struct Exchange {
    before: [u8; 0x90],
    spot: [u8; 0x48],
    tokens: [u8; 0x7c0 - 0xd8],
    dexes: [u8; 0x968 - 0x7c0],
    users: Users,
}
#[repr(C)]
pub struct Wallet {
    before: [u8; 0x3d],
    class: Option<bool>,
    after: [u8; 2],
}
type Users = IndexMap<User, Wallet>;
const _: () = {
    assert!(std::mem::size_of::<Wallet>() == 64);
    assert!(std::mem::offset_of!(Wallet, class) == 0x3d);
    assert!(std::mem::offset_of!(Exchange, users) == 0x968);
    assert!(std::mem::size_of::<Result<bool, Error>>() == 112);
    assert!(std::mem::size_of::<Key>() == 16);
};
#[repr(u16)]
pub enum Error {
    DuplicateVault(User) = 0,
    Missing = 0x36,
    ReduceOnly = 0x120,
    ApprovalRequired = 0x19d,
    Mixed = 0x19f,
    Conflict = 0x1a0,
    // ABI storage for the opaque error union. Only the tag is used here.
    Opaque([std::mem::MaybeUninit<u128>; 6]) = 417,
}
// Unlinked Rust ABI declarations. Only valid initialized records are in scope.
unsafe extern "Rust" {
    safe fn dex(
        user: User,
        id: usize,
        dexes: &[u8; 0x968 - 0x7c0],
        reduce: bool,
    ) -> Result<bool, Error>;
    safe fn pair(spot: &[u8; 0x48], id: usize) -> u8;
    safe fn token(tokens: &[u8; 0x7c0 - 0xd8], id: usize) -> u8;
    safe fn special(user: &User) -> bool;
    safe fn release(error: &mut Error);
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        release(self)
    }
}
mod wallets {
    use super::*;
    #[inline(never)]
    pub fn get<'a>(users: &'a mut Users, user: &User) -> Option<&'a mut Wallet> {
        users.get_mut(user)
    }
}
mod compare {
    use super::*;
    pub fn zero(a: &User) -> bool {
        a == &User::default()
    }
}
mod usermap {
    use super::*;
    pub fn set_class(stored: &mut Wallet, next: bool) -> Result<(), Error> {
        match stored.class {
            Some(old) => {
                if old == next {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                }
            }
            None => {
                stored.class = Some(next);
                Ok(())
            }
        }
    }
}
use usermap::set_class;
mod admission {
    use super::*;
    #[inline(never)]
    pub fn check_class(
        ctx: &mut Exchange,
        user: &User,
        keys: BTreeSet<Key>,
        reducing: bool,
    ) -> Result<(), Error> {
        let mut class = None;
        for key in keys {
            let next = match key {
                Key::Dex(i) => dex(*user, i, &ctx.dexes, reducing)?,
                Key::Market(Market::Perp(i)) => {
                    let index = i / 10_000;
                    dex(*user, index, &ctx.dexes, reducing)?
                }
                Key::Market(Market::Spot(i)) => {
                    if pair(&ctx.spot, i) == 0 {
                        continue;
                    }
                    true
                }
                Key::Token(i) => {
                    if token(&ctx.tokens, i) == 0 {
                        continue;
                    }
                    true
                }
                Key::Outcome => true,
                Key::Explicit(v) => !v,
            };
            if class.is_some_and(|prior| prior != next) {
                return Err(Error::Mixed);
            }
            class = Some(next);
        }
        let Some(next) = class else { return Ok(()) };
        if compare::zero(user) || special(user) {
            return Ok(());
        }
        let stored = wallets::get(&mut ctx.users, user).ok_or(Error::Missing);
        set_class(stored?, next)
    }
    #[inline(never)]
    pub fn accepted(ctx: &mut Exchange, user: &User, keys: BTreeSet<Key>, reducing: bool) -> bool {
        check_class(ctx, user, keys, reducing).is_ok()
    }
}
fn main() {
    std::hint::black_box(admission::accepted as *const ());
}
