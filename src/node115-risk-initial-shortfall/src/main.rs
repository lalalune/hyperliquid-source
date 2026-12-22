// SPDX-License-Identifier: MIT

use margin::oracle::Oracle;
use margin::qty::Signed;
use margin::state::UserState;
use std::hint::black_box;

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(UserState::initial_shortfall as fn(&UserState, &Oracle) -> Signed);
}
