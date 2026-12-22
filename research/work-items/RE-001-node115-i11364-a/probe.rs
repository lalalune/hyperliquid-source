#[no_mangle]
pub fn sum_pair(x: usize, y: usize) -> usize {
    x.wrapping_add(y)
}

#[no_mangle]
pub fn with_buffer(data: Vec<u8>, visit: fn(&[u8])) {
    visit(&data);
}
