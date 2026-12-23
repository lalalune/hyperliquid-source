extern "C-unwind" {
    fn SSL_get_rbio(s: *mut u8) -> *mut u8;
    fn BIO_get_data(b: *mut u8) -> *mut usize;
}
unsafe fn build(p: *mut *mut u8) {
    let b = SSL_get_rbio(*p);
    let data = BIO_get_data(b);
    *data.add(4) = 0;
}
fn main() {
    std::hint::black_box(build as *const ());
}
