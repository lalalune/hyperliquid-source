#[repr(transparent)]
pub struct Octet(pub u8);
pub struct Address(pub [u8; 20]);
fn bytes<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<[u8; 20], DecodeError> {
    d.claim_bytes_read(20)?;
    let mut buf = [0; 20];
    d.reader.take_fixed(&mut buf)?;
    Ok(buf)
}
#[inline(never)]
fn key<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Address, DecodeError> {
    let buf = bytes(d)?;
    Ok(Address(buf.map(Octet).map(|x| x.0)))
}
fn addr<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<[u8; 20], DecodeError> {
    Ok(key(d)?.0)
}
fn sig<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Proof, DecodeError> {
    let (r, s, v) = Decode::decode(d)?;
    Ok(Proof(r, s, v))
}
#[inline(never)]
pub fn row<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError> {
    Ok((addr(d)?, sig(d)?))
}
