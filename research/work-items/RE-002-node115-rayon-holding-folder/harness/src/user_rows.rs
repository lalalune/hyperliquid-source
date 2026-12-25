//! The two collects over registered users. Row sizes, offsets and drop glue come from the node; names are descriptive.
use super::*;
use rows::UserState;
use user_state::{view, SecondState as SecondChain, State as Chain, User, View};

pub struct ReaderA<'a> { pub state: &'a Chain }
impl ReaderA<'_> {
    #[inline]
    fn row(&self, user: &User) -> Option<(User, View)> {
        let state = self.state;
        if !state.registered.has_a(user) { return None; }
        view(&state.registry[0], *user, &state.dexes[0], false).map(|v| (*user, v))
    }
}
#[inline(never)]
pub fn rows_a(users: &IndexMap<User, UserState>, reader: &ReaderA) -> Vec<(User, View)> {
    users.par_iter().filter_map(|(user, _)| reader.row(user)).collect()
}
pub struct ReaderB<'a> { pub state: &'a SecondChain }
impl ReaderB<'_> {
    #[inline]
    fn row(&self, user: &User) -> Option<(User, View)> {
        let state = self.state;
        if state.registered.has_a(user) { view(&state.registry[0], *user, &state.dexes[0], false).map(|v| (*user, v)) } else { None }
    }
}
#[inline(never)]
pub fn rows_b(users: &IndexMap<User, UserState>, reader: &ReaderB) -> Vec<(User, View)> {
    users.par_iter().filter_map(|(user, _)| reader.row(user)).collect()
}
pub struct ReaderC<'a> { pub state: &'a Chain }
impl ReaderC<'_> {
    #[inline]
    fn row(&self, user: &User) -> Option<(User, View)> {
        let state = self.state;
        if !state.registered.has_d(user) { return None; }
        view(&state.registry[0], *user, &state.dexes[0], false).map(|v| (*user, v))
    }
}
#[inline(never)]
pub fn rows_c(users: &IndexMap<User, UserState>, reader: &ReaderC) -> Vec<(User, View)> {
    users.par_iter().filter_map(|(user, _)| reader.row(user)).collect()
}
pub struct ReaderD<'a> { pub state: &'a Chain }
impl ReaderD<'_> {
    #[inline]
    fn row(&self, user: &User) -> Option<(User, View)> {
        let state = self.state;
        state.registered.at(user)?;
        view(&state.registry[0], *user, &state.dexes[0], false).map(|v| (*user, v))
    }
}
#[inline(never)]
pub fn rows_d(users: &IndexMap<User, UserState>, reader: &ReaderD) -> Vec<(User, View)> {
    users.par_iter().filter_map(|(user, _)| reader.row(user)).collect()
}
pub struct ReaderE<'a> { pub state: &'a Chain }
impl ReaderE<'_> {
    #[inline]
    fn row(&self, user: &User) -> Option<(User, View)> {
        let state = self.state;
        if !state.registered.has_e(user) { return None; }
        let v = view(&state.registry[0], *user, &state.dexes[0], false)?;
        Some((*user, v))
    }
}
#[inline(never)]
pub fn rows_e(users: &IndexMap<User, UserState>, reader: &ReaderE) -> Vec<(User, View)> {
    users.par_iter().filter_map(|(user, _)| reader.row(user)).collect()
}
pub struct ReaderF<'a> { pub state: &'a Chain }
impl ReaderF<'_> {
    #[inline]
    fn row(&self, user: &User) -> Option<(User, View)> {
        let state = self.state;
        state.registered.has_a(user).then(|| view(&state.registry[0], *user, &state.dexes[0], false)).flatten().map(|v| (*user, v))
    }
}
#[inline(never)]
pub fn rows_f(users: &IndexMap<User, UserState>, reader: &ReaderF) -> Vec<(User, View)> {
    users.par_iter().filter_map(|(user, _)| reader.row(user)).collect()
}
pub fn run(users: &IndexMap<User, UserState>, chain: &Chain, second: &SecondChain) {
    black_box(rows_a(users, &black_box(ReaderA { state: chain })));
    black_box(rows_b(users, &black_box(ReaderB { state: second })));
    black_box(rows_c(users, &black_box(ReaderC { state: chain })));
    black_box(rows_d(users, &black_box(ReaderD { state: chain })));
    black_box(rows_e(users, &black_box(ReaderE { state: chain })));
    black_box(rows_f(users, &black_box(ReaderF { state: chain })));
    black_box(user_state::views(black_box(3)));
}
