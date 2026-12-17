#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::sync::LazyLock;
type Key = [u8; 20];
#[repr(C)]
#[derive(Default)]
struct State {
    head: [std::sync::atomic::AtomicUsize; 4],
    count: usize,
    tail: [usize; 10],
}
static EMPTY: LazyLock<State> = LazyLock::new(State::default);
type Map<T> = BTreeMap<Key, T>;
#[repr(C)]
struct House {
    prefix: [usize; 12],
    states: Map<State>,
    other: [usize; 147],
}
#[repr(C)]
struct Perp {
    prefix: [usize; 49],
    entries: Map<usize>,
    other: [usize; 12],
}
#[repr(C)]
struct Registry {
    perps: Vec<Perp>,
    more: std::cell::Cell<usize>,
}
#[repr(C)]
struct Query<'a> {
    houses: &'a Vec<House>,
    perps: &'a Registry,
    more: &'a Map<u32>,
    user: &'a std::cell::Cell<Key>,
    state: &'a State,
}
#[inline(never)]
fn find<'a, T>(m: &'a Map<T>, user: &Key) -> Option<&'a T> {
    std::hint::black_box(m).get(user)
}
#[inline(always)]
fn state<'a>(h: &'a House, u: Key) -> &'a State {
    find(&h.states, &u).unwrap_or(&EMPTY)
}
#[inline(never)]
fn scan(q: &Query) -> bool {
    if q.perps.perps.len() != q.houses.len() {
        report::report(5)
    }
    let iter = q.perps.perps.iter().zip(q.houses);
    let user = q.user;
    dex_registry::scan::any_account_entry(
        iter,
        |h| state(h, user.get()).count != 0,
        |p| find(&p.entries, &user.get()).is_some(),
        || q.global_hit(user.get()),
        || q.final_hit(),
    )
}
impl Query<'_> {
    fn global_hit(&self, user: Key) -> bool {
        find(self.more, &user).is_some()
    }
    fn final_hit(&self) -> bool {
        self.state.count != 0
    }
}
fn main() {
    std::hint::black_box(scan as fn(&Query) -> bool);
}

const _: () = {
    assert!(std::mem::size_of::<Perp>() == 0x200);
    assert!(std::mem::size_of::<House>() == 0x510);
    assert!(std::mem::offset_of!(Perp, entries) == 0x188);
    assert!(std::mem::offset_of!(House, states) == 0x60);
    assert!(std::mem::offset_of!(State, count) == 0x20);
};
