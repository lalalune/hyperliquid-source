use std::sync::OnceLock;
type Registry = [u64; 11];
// ABI stand-in only. Its body is excluded from the comparison.
#[inline(never)]
fn init_precompiles(mode: u8) -> Registry {
    std::hint::black_box([mode as u64; 11])
}
#[no_mangle]
pub fn registry<'a>(lock: &'a OnceLock<Registry>, mode: u8) -> &'a Registry {
    lock.get_or_init(|| init_precompiles(mode))
}
