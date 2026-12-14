#![forbid(unsafe_code)]
use bridge::{AbciState, CStaking, FoundCheckpoint, LoadContext, SubEd8};
use std::hint::black_box;
use std::sync::LazyLock;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
static CONFIG: LazyLock<String> = LazyLock::new(bridge::init);

#[allow(dead_code)]
#[path = "../../../../../src/node115-abci/src/state/restore.rs"]
mod restore;

use restore::{ABCI_STATE_TAG, POST_RESTORE_MARKER, RestoreRequest};

#[inline(never)]
pub fn find_checkpoint(dir: &String, height: u64) -> Option<FoundCheckpoint> {
    if black_box(false) {
        panic!("find");
    }
    black_box((dir, height));
    None
}

#[inline(never)]
pub fn resolve_tag(tag: &&str) -> String {
    if black_box(false) {
        panic!("tag");
    }
    black_box(tag);
    String::new()
}

#[inline(never)]
pub fn c_staking_step1(cs: &mut CStaking, t: u64) {
    if black_box(false) {
        panic!("cs1");
    }
    black_box((cs, t));
}

#[inline(never)]
pub fn sub_ed8_step(s: &mut SubEd8, t: u64) {
    if black_box(false) {
        panic!("ed8");
    }
    black_box((s, t));
}

#[inline(never)]
pub fn restore_state(request: RestoreRequest, ctx: LoadContext) -> Box<AbciState> {
    LazyLock::force(&CONFIG);
    let height = request.height;
    let dir = request.dir;
    let found = find_checkpoint(&dir, height).unwrap();
    let tag = resolve_tag(&ABCI_STATE_TAG);
    let mut state = bridge::load_state_tag1(&tag, found, ctx).unwrap();
    drop(tag);
    let persisted = state.height;
    assert_eq!(persisted, height);
    state.field_10 = height;
    state.field_18 = state.field_18.saturating_add(1);
    let t = state.field_30;
    state.field_20 = t;
    state.scheduled_freeze = 0;
    state.c_staking.field_68 = t;
    c_staking_step1(&mut state.c_staking, t);
    bridge::c_staking_step2(&mut state.c_staking);
    let t2 = state.field_30;
    state.sub_ed8.field_20 = t2;
    sub_ed8_step(&mut state.sub_ed8, t2);
    bridge::sub_40c0_step(&mut state.sub_40c0);
    state.lhvt_seal = 0;
    state.advt_seal = 0;
    state.field_39b0 = POST_RESTORE_MARKER;
    state
}

fn main() {
    black_box((
        restore_state as fn(RestoreRequest, LoadContext) -> Box<AbciState>,
        find_checkpoint as fn(&String, u64) -> Option<FoundCheckpoint>,
        resolve_tag as fn(&&str) -> String,
        c_staking_step1 as fn(&mut CStaking, u64),
        sub_ed8_step as fn(&mut SubEd8, u64),
    ));
}
