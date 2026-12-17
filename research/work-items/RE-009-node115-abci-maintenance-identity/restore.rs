#![forbid(unsafe_code)]
//! The selector, path and update helper bodies stand in for calls outside this FDE.
use bridge::*;
use std::{hint::black_box, sync::LazyLock};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
static CONFIG: LazyLock<String> = LazyLock::new(bridge::init);
const _: () =
    assert!(size_of::<State>() == 0x42c8 && std::mem::offset_of!(State, secondary) == 0xed8);
#[inline(never)]
fn exact(root: &String, height: u64) -> Option<Candidate> {
    black_box((root, height));
    black_box(None)
}
#[inline(never)]
fn path(names: &[&str; 1]) -> String {
    names.join("/")
}
#[inline(never)]
fn update<T>(p: &mut T, round: u64) {
    black_box((p, round));
}
#[inline(never)]
pub fn restore(req: Candidate, cfg: Config) -> Box<State> {
    LazyLock::force(&CONFIG);
    let height = req.height;
    let dir = req.dir;
    let entry = exact(&dir, height).unwrap();
    let mut state = bridge::load(&path(&["abci_state"]), entry, cfg).unwrap();
    let restored = state.height;
    assert_eq!(restored, height);
    state.loaded = height;
    state.sequence = state.sequence.saturating_add(1);
    state.mirror = state.round;
    state.freeze = 0;
    state.primary.round = state.round;
    update(&mut state.primary, state.round);
    bridge::finish(&mut state.primary);
    state.secondary.round = state.round;
    update(&mut state.secondary, state.round);
    bridge::last(&mut state.end);
    state.a = 0;
    state.b = 0;
    state.status = 2;
    state
}

fn main() {
    black_box(exact as fn(&String, u64) -> Option<Candidate>);
    black_box(path as fn(&[&str; 1]) -> String);
    black_box(restore as fn(Candidate, Config) -> Box<State>);
}
