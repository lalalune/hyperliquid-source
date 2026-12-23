use alloy_primitives::Signature;
use alloy_rlp::{Decodable, Result};
#[inline(never)]
fn pair(b: &mut &[u8], decode: impl FnOnce(&mut &[u8]) -> Result<bool>) -> Result<Signature> {
    let v = match decode(b) {
        Ok(x) => x,
        Err(e) => return Err(e),
    };
    let r = Decodable::decode(b)?;
    let s = Decodable::decode(b)?;
    Ok(Signature::new(r, s, v))
}
#[no_mangle]
pub fn read(b: &mut &[u8]) -> Result<Signature> {
    pair(b, bool::decode)
}
