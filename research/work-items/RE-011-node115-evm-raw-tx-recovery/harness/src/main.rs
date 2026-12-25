mod jem_shim;
pub mod error;
pub mod raw;
#[cfg(feature = "second-copy")]
mod place;
pub mod users;
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    users::keep();
    #[cfg(feature = "second-copy")]
    place::keep();
    std::hint::black_box(raw::recover_raw_transaction::<alloy_consensus::EthereumTxEnvelope<alloy_consensus::TxEip4844>> as *const ());
}
