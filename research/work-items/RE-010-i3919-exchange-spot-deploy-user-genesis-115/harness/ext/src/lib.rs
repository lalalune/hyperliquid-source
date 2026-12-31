#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_l1map::L1Map;
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::num::ParseIntError;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

impl User {
    pub const fn zero() -> Self {
        Self([0; 20])
    }
}

impl Hash for User {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[repr(transparent)]
pub struct Unval<T>(pub T);

impl Unval<String> {
    pub fn validate(&self) -> Result<&String, L1Error> {
        let _keep = String::new();
        if self.0.len() > 100 {
            return Err(L1Error::StringTooLong);
        }
        Ok(&self.0)
    }
}

#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Text(String) = 1,
    ParseInt(ParseIntError) = 0xbc,
    SpotDeploy(&'static str) = 0xee,
    UnknownToken = 0xfa,
    StringTooLong = 0x158,
    Last(String) = 0x1a1,
}

impl From<ParseIntError> for L1Error {
    fn from(e: ParseIntError) -> Self {
        L1Error::ParseInt(e)
    }
}

#[repr(C)]
pub struct TokenInfo(pub [u64; 43]);

#[repr(C)]
pub struct SpotMeta {
    pub a: [u8; 0x28],
    pub tokens: Vec<TokenInfo>,
}

impl SpotMeta {
    pub fn validate_token(&self, token: usize) -> Result<usize, L1Error> {
        if token >= self.tokens.len() {
            return Err(L1Error::UnknownToken);
        }
        Ok(token)
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub meta: SpotMeta,
    pub cell: std::cell::Cell<u8>,
    pub pad: [u8; 0x510 - 0x41],
    pub token_to_max_supply: L1Map<usize, u64>,
}

#[repr(C)]
pub struct StakingOrHl(pub [u8; 0x10]);

impl SpotClearinghouse {
    #[inline(never)]
    pub fn check_genesis_limits(
        &self,
        token: usize,
        users: &[(User, Unval<String>)],
        existing: &[(usize, Unval<String>)],
    ) -> Result<bool, L1Error> {
        black_box((self, token, users, existing));
        if black_box(false) {
            return Err(black_box(L1Error::Pad(black_box([0; 6]))));
        }
        Ok(black_box(true))
    }

    #[inline(never)]
    pub fn check_genesis_update(
        &self,
        token: usize,
        users: &[(User, Unval<String>)],
        existing: &[(usize, Unval<String>)],
        blacklist: Option<&Vec<(User, bool)>>,
    ) -> Result<(), L1Error> {
        black_box((self, token, users, existing, blacklist));
        if black_box(false) {
            return Err(black_box(L1Error::Pad(black_box([0; 6]))));
        }
        Ok(())
    }

    #[inline(never)]
    pub fn compute_existing_distribution(
        &self,
        token: usize,
        existing_token: usize,
        wei: u64,
        staking: &StakingOrHl,
        blacklist: Option<&Vec<(User, bool)>>,
    ) -> Result<Vec<(User, u64)>, L1Error> {
        black_box((self, token, existing_token, wei, staking, blacklist));
        if black_box(false) {
            return Err(black_box(L1Error::Pad(black_box([0; 6]))));
        }
        Ok(black_box(Vec::new()))
    }

    #[inline(never)]
    pub fn write_user_genesis(&mut self, token: usize, users: &[(User, u64)]) {
        black_box((self, token, users));
    }

    #[inline(never)]
    pub fn write_existing_genesis(&mut self, token: usize, existing: &[(usize, u64)]) {
        black_box((self, token, existing));
    }

    #[inline(never)]
    pub fn update_genesis_blacklist(&mut self, token: usize, blacklist: &Vec<(User, bool)>) {
        black_box((self, token, blacklist));
    }
}

#[inline(never)]
pub fn ext_push_u(v: &mut Vec<(User, u64)>, x: (User, u64)) {
    v.push(x);
}

#[inline(never)]
pub fn ext_push_e(v: &mut Vec<(usize, u64)>, x: (usize, u64)) {
    v.push(x);
}
