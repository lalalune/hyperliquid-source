// MIT. Retain monomorphizations from the two vendored packages.
fn main() {
    use std::hint::black_box;

    black_box(base64::encode::<&'static [u8]> as *const ());
    black_box(shlex::bytes::try_quote as *const ());
}
