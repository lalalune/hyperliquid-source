#![no_std]

#[unsafe(no_mangle)]
pub fn permute(state: &mut [u64; 25]) {
    keccak::Keccak::new().with_f1600(|f| f(state));
}
