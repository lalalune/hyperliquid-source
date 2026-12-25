//! Transfer of a frozen user's balance to the EVM side of a token, asked for by the token's deployer.
use crate::err::L1Error;
use staking::{Staking, User};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Balance { pub total: u64, pub hold: u64, pub entry: u64 }
#[derive(Default)]
#[repr(C)]
pub struct UserState { pub balances: L1Map<usize, Balance>, rest: [u64; 6] }
static EMPTY: LazyLock<UserState> = LazyLock::new(UserState::default);
#[inline(never)]
fn ring_search(rows: &VecDeque<(usize, Balance)>, key: &usize) -> Result<usize, usize> { rows.binary_search_by(|(k, _)| k.cmp(key)) }
/// Row lookup: the ring is searched out of line, the tree in place.
impl L1Map<usize, Balance> {
    fn get(&self, key: &usize) -> Option<&Balance> { match self { Self::Small(rows) => ring_search(rows, key).ok().and_then(|i| rows.get(i)).map(|(_, v)| v), Self::Large(tree) => tree.get(key) } }
}
pub type Users = indexmap::IndexMap<User, UserState>;
#[inline(never)]
fn user_row<'a>(users: &'a Users, user: &User) -> Option<&'a UserState> { users.get(user) }
#[repr(C)]
pub struct TokenInfo { _head: [u64; 2], pub frozen: Option<BTreeSet<User>>, _mid: [u64; 0x22], _flags: [u8; 2], pub deployer: Option<User>, _t: u8 }
const _: [(); 0x158] = [(); std::mem::size_of::<TokenInfo>()];
const _: [(); 0x142] = [(); std::mem::offset_of!(TokenInfo, deployer)];
#[repr(C)]
pub struct Spot { pub native: Option<usize>, pub pairs: Vec<[u64; 4]>, pub tokens: Vec<TokenInfo>, _p: [u8; 0x3f0 - 0xc0], pub users: Users }
impl Spot {
    fn token(&self, token: usize) -> &TokenInfo { self.tokens.get(token).unwrap() }
    fn user_state(&self, user: User) -> &UserState { user_row(&self.users, &user).unwrap_or(&EMPTY) }
}
#[repr(C)]
pub struct State<const S: usize> { _p0: [u64; 16], pub spot: Spot, _p1: [u8; S], pub counter: std::cell::Cell<u64>, pub staking: Staking }
pub type ShortState = State<{ 0x3f00 - 0x3f0 - std::mem::size_of::<Users>() }>;
pub type LongState = State<{ 0x4a70 - 0x3f0 - std::mem::size_of::<Users>() }>;
const _: [(); 0x3f08] = [(); std::mem::offset_of!(ShortState, staking)];
pub enum Kind { A(u64), B(u64), C(u64), Plain }
pub struct Transfer { user: User, destination: User, token: usize, wei: u64, signer: Option<User>, fee: Option<u64>, note: Note, kind: Kind }
/// Unread part of the record: only the first word is written here.
pub struct Note(std::mem::MaybeUninit<Option<[u64; 10]>>);
impl Note { fn none() -> Self { Note(std::mem::MaybeUninit::new(None)) } }
const _: [(); 0x10] = [(); std::mem::offset_of!(Transfer, kind)];
const _: [(); 0x20] = [(); std::mem::offset_of!(Transfer, token)];
const _: [(); 0x30] = [(); std::mem::offset_of!(Transfer, note)];
const _: [(); 0x88] = [(); std::mem::offset_of!(Transfer, user)];
pub struct Sent { text: String, first: u64, second: u64 }
#[inline(never)]
fn send<const S: usize>(state: &State<S>, transfer: Transfer) -> Result<Sent, L1Error> { black_box((state as *const _ as usize, &transfer)); if black_box(1) == 2 { return Err(L1Error::Text(String::from("a"))); } Ok(Sent { text: String::from("b"), first: 1, second: 2 }) }
/// Balance of a token. The size test vanishes after instantiation; it keeps the helper out of rustc's own inliner.
fn balance_of<T: Ord>(user: &UserState, token: usize, _order: T) -> u64 {
    if std::mem::size_of::<T>() > 1 << 20 { std::process::abort(); }
    if std::mem::align_of::<T>() > 1 << 20 { std::process::abort(); }
    if std::mem::size_of::<T>() > 1 << 21 { std::process::abort(); }
    user.balances.get(&token).map_or(0, |balance| balance.total)
}
/// The handler has a module, and so a codegen unit, of its own.
pub mod frozen { use super::*;
/// The deployer of the token must be the signer; for a validator or the zero address the token must have none.
fn check_deployer<const S: usize>(state: &State<S>, signer: &User, token: usize) -> Result<(), L1Error> {
    let expected = if state.staking.is_active_validator(signer) || *signer == User::default() { None } else { Some(*signer) };
    if state.spot.token(token).deployer != expected {
        return Err(L1Error::NotTokenDeployer);
    }
    Ok(())
}
#[inline(never)]
pub fn send_for_frozen<const S: usize>(state: &State<S>, signer: &User, user: &User, token: usize) -> Result<(), L1Error> {
    check_deployer(state, signer, token)?;
    let info = state.spot.token(token);
    let frozen = info.frozen.as_ref().map_or(false, |frozen| frozen.contains(user));
    if !frozen {
        return Err(L1Error::NotFrozen);
    }
    let destination = if state.spot.native.is_some_and(|native| token == native) {
        [0x22; 20]
    } else {
        let number = token.to_be_bytes();
        let mut address = [0u8; 20];
        address[12..].copy_from_slice(&number);
        address[0] = 0x20;
        address
    };
    let wei = balance_of(state.spot.user_state(*user), token, 0u8);
    send(state, Transfer { user: *user, destination, token, wei, signer: Some(*signer), fee: None, note: Note::none(), kind: Kind::Plain })?;
    Ok(())
}
}

pub fn anchor() {
    black_box(frozen::send_for_frozen as fn(&ShortState, _, _, _) -> _);
    black_box(frozen::send_for_frozen as fn(&LongState, _, _, _) -> _);
}
