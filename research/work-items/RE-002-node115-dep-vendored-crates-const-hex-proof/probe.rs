#[no_mangle]
pub fn array32(input: &[u8]) -> Result<[u8; 32], const_hex::FromHexError> {
    const_hex::decode_to_array(input)
}
