use std::collections::{BTreeMap, VecDeque};
enum History {
    Ring(VecDeque<(u64, u64)>),
    Tree(BTreeMap<u64, u64>),
}
#[repr(C)]
struct State {
    prefix: [u64; 16],
    selector: Option<u64>,
    mid: [u64; 160],
    history: History,
    after: [u8; 0xb9a - 0x5b0],
    mode: u8,
    tail: [u8; 0xd88 - 0xb9b],
    staking: [u64; 1],
}
unsafe extern "Rust" {
    safe fn stage(staking: &[u64; 1], mode: u8, state: &State, selected: Option<u64>) -> [u64; 8];
    safe fn consume(out: [u64; 8], owner: &mut State, flag: bool) -> [u64; 9];
}
unsafe extern "Rust" {
    safe fn find(q: &VecDeque<(u64, u64)>, key: &u64) -> Result<usize, usize>;
}
#[unsafe(no_mangle)]
fn step(owner: &mut &mut State, flag: bool) -> [u64; 9] {
    let mode = owner.mode;
    let value = owner.selector.and_then(|key| match &owner.history {
        History::Tree(tree) => tree.get(&key),
        History::Ring(q) => find(q, &key).ok().and_then(|i| q.get(i)).map(|row| &row.1),
    });
    let value = value.copied();
    let rows = stage(&owner.staking, mode, owner, value);
    consume(rows, owner, flag)
}
const _: () = assert!(std::mem::offset_of!(State, history) == 0x590);
