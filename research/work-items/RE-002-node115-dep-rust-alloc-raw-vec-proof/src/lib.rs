#[no_mangle]
pub fn push(v: &mut Vec<[u64; 8]>, x: [u64; 8]) {
    v.push(x);
}
#[no_mangle]
pub fn extend(v: &mut Vec<[u64; 8]>, x: &[[u64; 8]]) {
    v.extend_from_slice(x)
}
