//! Clean-room harness for node #115 0x44e8140: ethers-core 2.0.14
//! `<(String, Address, u64, u64) as AbiEncode>::encode`, the ABI encoder that
//! vaults `new_sub_account_user` (0x366aca0) calls before Keccak-256.
#![forbid(unsafe_code)]
use ethers_core::abi::AbiEncode;
use ethers_core::types::Address;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// ("createSubAccount", master, number of existing sub-accounts, time in ms)
pub type SubAccountSeed = (String, Address, u64, u64);

fn main() {
    core::hint::black_box(<SubAccountSeed as AbiEncode>::encode as fn(SubAccountSeed) -> Vec<u8>);
}
