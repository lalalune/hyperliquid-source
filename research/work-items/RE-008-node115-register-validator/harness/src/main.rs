//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
pub mod agent;
pub mod l1_map;
pub mod staking;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    use staking::*;
    // keep the compared function reachable without letting LLVM see its arguments
    std::hint::black_box(
        Staking::register_validator as fn(&mut Staking, &ethers_core::types::H160, &Registration, Chain) -> Result<(), Error>,
    );
}
