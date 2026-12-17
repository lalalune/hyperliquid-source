// Keep the upstream function reachable for static inspection only.
fn main() {
    std::hint::black_box(ethers_core::utils::public_key_to_address as *const ());
}
