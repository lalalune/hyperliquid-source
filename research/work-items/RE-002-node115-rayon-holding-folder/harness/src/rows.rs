//! The collects. Row sizes, offsets and drop glue come from the node; names are descriptive.
use super::*;
use std::hash::{Hash, Hasher};

pub use user_state::User;
/// 64-byte map value; a mode byte is at +0x3c.
#[repr(C)]
pub struct UserState { pub head: [u64; 7], pub flags: u32, pub mode: Mode }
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
/// Two switches at +0x148 and +0x149.
#[repr(C)]
pub struct Rules { pub head: [u64; 41], pub unified: bool, pub standard: bool }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Mode { A, B, C, D, E }
impl Rules {
    /// Whether the rules leave out accounts of this mode.
    #[inline]
    fn skips(&self, mode: Mode) -> bool { if mode == Mode::E { self.unified } else { self.standard || mode < Mode::C } }
}
/// Stand-in for the test of one user on one dex.
#[inline(never)]
pub fn holding(tag: &u64, user: &User, dex: &Dex) -> Option<(usize, u64)> { black_box((tag, user, dex)); black_box(None) }
pub struct Reader<'a> { pub rules: &'a Rules, pub dexes: &'a Vec<Dex>, pub tag: &'a u64 }
impl Reader<'_> {
    #[inline]
    fn list(&self, user: User, mode: Mode) -> Option<Vec<(usize, u64)>> {
        if self.rules.skips(mode) { return None; }
        let dexes = self.dexes;
        let tag = self.tag;
        let v: Vec<(usize, u64)> = dexes.iter().filter_map(|dex| holding(tag, &user, dex)).collect();
        (!v.is_empty()).then_some(v)
    }
}
/// Per user the dexes with a holding, for the modes that the rules allow.
#[inline(never)]
pub fn holdings(state: &State, reader: &Reader) -> Vec<(User, Vec<(usize, u64)>)> {
    state.users.par_iter().filter_map(|(user, s)| reader.list(*user, s.mode).map(|v| (*user, v))).collect()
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
