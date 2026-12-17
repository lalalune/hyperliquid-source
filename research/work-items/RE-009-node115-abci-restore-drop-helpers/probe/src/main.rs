#![forbid(unsafe_code)]
use bridge::{Context, Found, State};
use std::hint::black_box;
use std::sync::LazyLock;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
static CONFIG: LazyLock<String> = LazyLock::new(bridge::init);
const ABCI_STATE_TAG: &str = "abci_state";

pub struct RestoreRequest {
    pub dir: String,
    pub height: u64,
}

#[inline(never)]
fn find_checkpoint(dir: &String, height: u64) -> Option<(String, u64)> {
    black_box((dir, height));
    None
}
#[inline(never)]
fn resolve_state_tag(tag: &&str) -> String {
    black_box(tag).to_string()
}
#[inline(never)]
fn prepare_staking(sub: &mut [u64; 13], value: u64) {
    black_box((sub, value));
}
#[inline(never)]
fn reset_ed8(sub: &mut [u64; 4], value: u64) {
    black_box((sub, value));
}

#[inline(always)]
fn persisted(state: &State) -> u64 {
    state.persisted_28
}

#[inline(never)]
pub fn restore(request: RestoreRequest, ctx: Context) -> Box<State> {
    LazyLock::force(&CONFIG);
    let height = request.height;
    let dir = request.dir;
    let (path, extra) = find_checkpoint(&dir, height).unwrap();
    let mut state = bridge::load_state(&resolve_state_tag(&ABCI_STATE_TAG), Found { path, extra }, ctx).unwrap();
    assert_eq!(persisted(&state), height);
    state.height_10 = height;
    state.counter_18 = state.counter_18.saturating_add(1);
    let value = state.current_30;
    state.saved_20 = value;
    state.freeze_10e8 = 0;
    state.staking_df0 = value;
    prepare_staking(&mut state.staking_d88, value);
    bridge::finish_staking(&mut state.staking_d88);
    let refreshed = state.current_30;
    state.reset_ef8 = refreshed;
    reset_ed8(&mut state.reset_ed8, refreshed);
    bridge::reset_40c0(&mut state.sub_40c0);
    state.seal_3e28 = 0;
    state.seal_3ee0 = 0;
    state.marker_39b0 = 2;
    state
}
/// Second owner of an unboxed state, so its drop glue stays a separate function.
#[inline(never)]
fn discard(state: State) {
    black_box(&state);
}

fn main() {
    black_box(discard as fn(State));
    black_box(restore as fn(RestoreRequest, Context) -> Box<State>);
    black_box(find_checkpoint as fn(&String, u64) -> Option<(String, u64)>);
    black_box(resolve_state_tag as fn(&&str) -> String);
    black_box(prepare_staking as fn(&mut [u64; 13], u64));
    black_box(reset_ed8 as fn(&mut [u64; 4], u64));
}
