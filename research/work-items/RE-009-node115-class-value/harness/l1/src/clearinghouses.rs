//! Perpetual clearinghouses, one for each dex.
use crate::{qtys::{Ntl, Signed}, spot::User};
use val_base::IndexMap;
use std::{collections::BTreeMap, sync::LazyLock};

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Text(String) = 0,
    Words(Vec<u64>) = 1,
    Map(BTreeMap<u64, String>) = 2,
    Many(Vec<String>) = 3,
    Wide(u128, [u64; 10]) = 4,
    NoClearinghouse = 0x156,
    Last = 417,
}

pub struct UserState(pub [u64; 15]);
pub type Users = IndexMap<User, UserState>;
pub struct Totals { pub value: Signed, pub required: u64, pub notional: u64, pub balance: Signed }
pub enum Requirement { Initial(u8), Maintenance, Transfer }
pub struct Oracle([u64; 0x73]);

unsafe extern "Rust" {
    fn totals(state: &UserState, all: bool, requirement: Requirement, oracle: &Oracle, store: &Clearinghouse) -> Totals;
    fn default_state() -> UserState;
}
static DEFAULT: LazyLock<UserState> = LazyLock::new(|| unsafe { default_state() });

#[repr(C)]
pub struct Clearinghouse {
    before: [u64; 12],
    users: Users,
    middle: [u64; 20],
    oracle: Oracle,
    pub quote_ratio: f64,
    after: [std::cell::Cell<u64>; 5],
}

impl Clearinghouse {
    fn state(&self, user: User) -> &UserState {
        self.users.get(&user).unwrap_or(&DEFAULT)
    }

    #[inline]
    pub fn value(&self, user: User) -> Signed {
        let totals = unsafe { totals(self.state(user), true, Requirement::Maintenance, &self.oracle, self) };
        totals.value.scale(self.quote_ratio)
    }
}

impl Clearinghouse {
    /// An amount in the quote of this dex. An amount near the range limit stays as it is.
    #[inline]
    pub fn in_quote(&self, value: Ntl) -> Ntl {
        if value.0 > u64::MAX / 100 { value } else { Signed(value.0 as i64).scale(self.quote_ratio).positive() }
    }
}

pub struct Clearinghouses(pub Vec<Clearinghouse>);

impl Clearinghouses {
    pub fn first(&self) -> &Clearinghouse {
        self.0.first().ok_or(Error::NoClearinghouse).unwrap()
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Error>() == 112);
    assert!(offset_of!(Clearinghouse, users) == 0x60);
    assert!(offset_of!(Clearinghouse, oracle) == 0x148);
    assert!(offset_of!(Clearinghouse, quote_ratio) == 0x4e0);
    assert!(size_of::<Clearinghouse>() == 0x510);
};
