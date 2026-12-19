//! Default of the staking per-user state read through LazyLock (node 115 0x3d1ea50, static 0x64fd9f8).
use chrono::NaiveDateTime;
use std::hint::black_box;
use std::sync::LazyLock;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Default)]
pub struct UserState {
    pub f: bool,
    pub a: u64,
    pub b: u64,
    pub t: NaiveDateTime,
}

pub static EMPTY_USER_STATE: LazyLock<UserState> = LazyLock::new(UserState::default);

fn main() {
    let s: &UserState = black_box(&*EMPTY_USER_STATE);
    black_box((s.a, s.b, s.t, s.f));
}
