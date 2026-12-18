// MIT. Appended to the digest-checked error-fields probe by build.sh.
fn main() {
    retain();
}

// Keep the full borrowed argument of the hardfork serializer visible.
#[no_mangle]
pub fn retain_hardfork() {
    std::hint::black_box(
        Hardfork::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
    );
}
