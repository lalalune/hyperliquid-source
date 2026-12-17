#![forbid(unsafe_code)]
#![allow(dead_code)]

use dh_stubs::{UserState, EMPTY_USER_STATE};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[inline(never)]
pub fn vd_bsearch(d: &VecDeque<([u8; 20], UserState)>, k: &[u8; 20]) -> Result<usize, usize> {
    black_box((d, k));
    black_box(Err(0))
}

impl L1Map<[u8; 20], UserState> {
    #[inline]
    pub fn get(&self, k: &[u8; 20]) -> Option<&UserState> {
        match self {
            Self::Small(d) => {
                let idx = vd_bsearch(d, k).ok()?;
                d.get(idx).map(|(_, v)| v)
            }
            Self::Large(m) => m.get(k),
        }
    }
}

#[repr(C)]
pub struct ExchangeDelegStub {
    pub pad: [u8; 0x4b68],
    pub user_states: L1Map<[u8; 20], UserState>,
}

#[inline(never)]
pub fn deleg_get_user_state<'a>(
    ex: &'a ExchangeDelegStub,
    user: &[u8; 20],
) -> &'a UserState {
    ex.user_states.get(user).unwrap_or(&*EMPTY_USER_STATE)
}
