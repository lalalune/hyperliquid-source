#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let e: ethers_signers::WalletError = std::hint::black_box(ethers_signers::WalletError::Eip712Error(String::new()));
    println!("{:?}", e);
}
