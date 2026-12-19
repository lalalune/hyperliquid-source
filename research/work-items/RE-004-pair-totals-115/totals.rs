#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../RE-010-node115-system-full-balance-identity/harness/l1/src/lib.rs"]
mod risk;
use risk::SpotUserState;

// The candidate is the array mapping instantiated here, not the caller adapter.
#[unsafe(no_mangle)]
pub fn totals(pair: [usize; 2], state: &SpotUserState) -> [u64; 2] {
    pair.map(|key| state.balance(key).total_wei)
}

#[cfg(test)]
mod controls;
