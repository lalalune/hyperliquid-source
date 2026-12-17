#[no_mangle]
pub fn owned(input: &[u8], engine: &base64::engine::fast_portable::FastPortable) -> String {
    base64::encode_engine(input, engine)
}
