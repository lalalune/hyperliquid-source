#![forbid(unsafe_code)]

use credit_stubs::L1Map;
use indexmap::IndexMap;
use std::panic::Location;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct User(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Token(pub usize);

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Ntl(pub u64);

impl Ntl {
    #[inline]
    #[track_caller]
    pub fn sat_add(self, other: Ntl) -> Ntl {
        match self.0.checked_add(other.0) {
            Some(v) => Ntl(v),
            None => {
                credit_stubs::bug_log(false, Location::caller());
                Ntl(self.0.saturating_add(other.0))
            }
        }
    }

    #[inline]
    #[track_caller]
    pub fn sat_add_assign(&mut self, other: Ntl) {
        *self = self.sat_add(other);
    }
}

#[derive(Default)]
pub struct TokenFeeState {
    pub extra_credit: Ntl,
    pub credit: Ntl,
    pub pad10: u64,
    pub primary_paid: Ntl,
    pub net_fee: Ntl,
    pub protocol_fee: Ntl,
}

#[repr(C)]
#[derive(Default)]
pub struct StoredUserState {
    pub pad: [u64; 20],
    pub token_states: L1Map<Token, TokenFeeState>,
}

#[repr(C)]
pub struct FeeTracker {
    pub pad0: [u64; 22],
    pub user_states: IndexMap<User, StoredUserState>,
    pub pad1: [u64; 8],
    pub secondary_credits: L1Map<User, L1Map<Token, Ntl>>,
}

impl FeeTracker {
    /// Matches node #115 `0x3c1a3f0..0x3c1a50b` (283 B): `FeeTracker::credit_fee_extra`.
    #[inline(never)]
    pub fn credit_fee_extra(&mut self, user: User, token: Token, fee: Ntl) {
        self.user_states
            .entry(user)
            .or_default()
            .token_states
            .entry(token)
            .or_default()
            .extra_credit
            .sat_add_assign(fee);
    }

    /// Matches node #115 `0x3c1a250..0x3c1a3eb` (411 B): `FeeTracker::credit_fee_secondary`.
    #[inline(never)]
    pub fn credit_fee_secondary(&mut self, user: User, token: Token, fee: Ntl) {
        if fee.0 == 0 {
            return;
        }
        self.user_states
            .entry(user)
            .or_default()
            .token_states
            .entry(token)
            .or_default()
            .credit
            .sat_add_assign(fee);
        self.secondary_credits
            .entry(user)
            .or_default()
            .entry(token)
            .or_default()
            .sat_add_assign(fee);
    }

    // Standard IndexMap query methods present on FeeTracker (ensuring shared
    // IndexMap::hash and RawTable::find stay out-of-line as in hl-node).
    #[inline(never)]
    pub fn get_state(&self, user: &User) -> Option<&StoredUserState> {
        self.user_states.get(user)
    }

    #[inline(never)]
    pub fn get_state_mut(&mut self, user: &User) -> Option<&mut StoredUserState> {
        self.user_states.get_mut(user)
    }

    #[inline(never)]
    pub fn contains_user(&self, user: &User) -> bool {
        self.user_states.contains_key(user)
    }

    #[inline(never)]
    pub fn get_idx(&self, user: &User) -> Option<usize> {
        self.user_states.get_index_of(user)
    }

    #[inline(never)]
    pub fn insert_state(&mut self, user: User, st: StoredUserState) -> Option<StoredUserState> {
        self.user_states.insert(user, st)
    }
}
