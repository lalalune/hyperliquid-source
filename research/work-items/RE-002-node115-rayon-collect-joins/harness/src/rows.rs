//! The collects. Row sizes, offsets and drop glue come from the node; names are descriptive.
use super::*;
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
impl Hash for User {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) { state.write(&self.0) }
}
/// 64-byte map value; a mode byte is at +0x3c.
#[repr(C)]
pub struct UserState { pub head: [u64; 7], pub flags: u32, pub mode: u8 }
/// 152 bytes, no drop glue.
#[derive(Clone, Copy)]
pub struct Fill(pub [u64; 19]);
/// 16 bytes, no drop glue.
#[derive(Clone, Copy)]
pub struct Mark(pub f64, pub u32);
/// 0x510 bytes.
pub struct Dex { pub rows: [u64; 162] }
pub struct State { pub users: IndexMap<User, UserState>, pub dexes: Vec<Dex>, pub px: Vec<u64> }
impl State { pub fn new() -> Self { Self { users: IndexMap::new(), dexes: Vec::new(), px: Vec::new() } } }
pub struct Fees<'a> { pub state: &'a State, pub day: u32, pub tier: u64, pub extra: [u64; 2] }
pub struct Flags { pub unified: bool, pub standard: bool }
/// 88 bytes; two of its maps have their lengths at +0x38 and +0x50.
#[repr(C)]
pub struct Orders { pub r: [u64; 5], pub b: [u64; 3], pub u: [u64; 3] }

impl Fees<'_> {
    #[inline(never)]
    pub fn select(&self, user: &User, state: &UserState) -> Vec<Fill> { black_box((user, state, self.day, self.tier, self.extra)); black_box(Vec::new()) }
}
impl Dex {
    #[inline(never)]
    pub fn holding(&self, user: &User) -> Option<u64> { black_box((self, user)); black_box(None) }
}
impl State {
    #[inline(never)]
    pub fn mark(&self, asset: u64) -> Option<Mark> { black_box((self, asset)); black_box(None) }
}

/// Per user the fills that `select` returns, users without any left out.
#[inline(never)]
pub fn fills(state: &State, fees: &Fees) -> Vec<(User, Vec<Fill>)> {
    state.users.par_iter().filter_map(|(user, s)| {
        let v = fees.select(user, s);
        if v.is_empty() { None } else { Some((*user, v)) }
    }).collect()
}
/// Per user the dexes with a holding, for the modes that the flags allow.
#[inline(never)]
pub fn holdings(state: &State, flags: &Flags) -> Vec<(User, Vec<(usize, u64)>)> {
    state.users.par_iter().filter_map(|(user, s)| {
        if s.mode == 4 { if flags.unified { return None; } } else if s.mode < 2 || flags.standard { return None; }
        let v: Vec<(usize, u64)> = state.dexes.iter().enumerate().filter_map(|(i, d)| d.holding(user).map(|h| (i, h))).collect();
        if v.is_empty() { None } else { Some((*user, v)) }
    }).collect()
}
/// Users whose two order maps are empty.
#[inline(never)]
pub fn empty_users(rows: &[(User, Orders)]) -> BTreeSet<User> {
    let refs: Vec<(&User, &Orders)> = rows.iter().map(|(k, v)| (k, v)).collect();
    refs.into_par_iter().filter_map(|(user, o)| if o.b[2] == 0 && o.u[2] == 0 { Some(*user) } else { None }).collect()
}
#[inline(never)]
pub fn empty_users_2(rows: &[(User, Orders)], skip: &u64) -> BTreeSet<User> {
    let refs: Vec<(&User, &Orders)> = rows.iter().map(|(k, v)| (k, v)).collect();
    refs.into_par_iter().filter_map(|(user, o)| if o.b[2] == 0 && o.u[2] == *skip { Some(*user) } else { None }).collect()
}
/// The assets that have a mark.
#[inline(never)]
pub fn marks(assets: Vec<u64>, state: &State) -> Vec<(u64, Mark)> {
    assets.into_par_iter().filter_map(|a| state.mark(a).map(|m| (a, m))).collect()
}
