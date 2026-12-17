#[no_mangle]
pub fn indexed(bytes: &[u8], i: usize) -> u8 {
    bytes[i]
}

fn main() {
    std::hint::black_box(optional as fn(Option<u8>, Option<u8>, Result<u8, u8>) -> (u8, u8, u8));
    std::hint::black_box(indexed as fn(&[u8], usize) -> u8);
}

#[no_mangle]
pub fn optional(x: Option<u8>, y: Option<u8>, z: Result<u8, u8>) -> (u8, u8, u8) {
    (x.unwrap(), y.expect("missing"), z.unwrap())
}
