extern crate aurora_engine_modexp;
#[no_mangle]
pub fn adapter(_: &(), b: &[u8], e: &[u8], m: &[u8]) -> Result<Vec<u8>, String> {
    Ok(aurora_engine_modexp::modexp(b, e, m))
}
