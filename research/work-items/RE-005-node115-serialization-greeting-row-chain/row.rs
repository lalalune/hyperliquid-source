#[repr(C)]
pub struct Wire([u64; 4], [u64; 4], u8);

#[inline(never)]
pub fn read_sig<R: Reader>(d: Dec<R>) -> Result<Wire, DecodeError> {
    Ok(Wire(read_words(d)?, read_words(d)?, u8::decode(d)?))
}

fn field<R: Reader>(d: Dec<R>) -> Result<Proof, DecodeError> {
    let sig = read_sig(d)?;
    Ok(Proof(sig.0, sig.1, sig.2))
}
