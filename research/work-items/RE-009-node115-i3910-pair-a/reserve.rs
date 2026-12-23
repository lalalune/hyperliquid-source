#![forbid(unsafe_code)]
pub fn reserve_bytes(v: &mut Vec<u8>, n: usize) {
    v.reserve(n)
}
pub fn reserve_heights(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
