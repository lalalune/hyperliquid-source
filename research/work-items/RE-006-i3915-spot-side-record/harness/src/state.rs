//! Spot user states and pair metadata: the fields the record builder reaches.
use super::Address;
use std::sync::LazyLock;

/// A user's spot balances, 0x50 bytes. Only its identity is used here.
#[derive(Default)]
#[repr(C)]
pub struct SpotUserState {
    pub words: [u64; 10],
}
#[repr(C)]
pub struct UserStates {
    pub words: [u64; 9],
}
/// One 32-byte spot pair: base and quote token, then two unused words.
#[repr(C)]
pub struct SpotPair {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}
#[repr(C)]
pub struct Clearinghouse {
    pub prefix: [u64; 2],
    pub pairs: Vec<SpotPair>,
    pub middle: [u64; 105],
    pub users: UserStates,
}
unsafe extern "Rust" {
    fn lookup<'a>(users: &'a UserStates, user: &Address) -> Option<&'a SpotUserState>;
    fn paired_totals(tokens: [usize; 2], state: &SpotUserState) -> [u64; 2];
    fn default_state() -> SpotUserState;
}
/// Bodies that the node calls directly; only the call boundary is modelled.
#[inline(never)]
pub fn state_get<'a>(users: &'a UserStates, user: &Address) -> Option<&'a SpotUserState> {
    unsafe { lookup(users, user) }
}
#[inline(never)]
pub fn totals(tokens: [usize; 2], state: &SpotUserState) -> [u64; 2] {
    unsafe { paired_totals(tokens, state) }
}
static DEFAULT: LazyLock<SpotUserState> = LazyLock::new(|| unsafe { default_state() });
impl Clearinghouse {
    pub fn user_state(&self, user: Address) -> &SpotUserState {
        state_get(&self.users, &user).unwrap_or(&DEFAULT)
    }
    pub fn tokens(&self, pair: usize) -> [usize; 2] {
        self.pairs[pair].tokens
    }
    /// The user's totals of both tokens of a pair.
    pub fn pair_totals(&self, user: Address, pair: usize) -> [u64; 2] {
        let state = self.user_state(user);
        totals(self.tokens(pair), state)
    }
}
