struct Inner([u8; 20]);
struct Addr(Inner);

impl Decode for Inner {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Inner(address(d)?))
    }
}
impl Decode for Addr {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(Addr(Inner::decode(d)?))
    }
}
#[inline(never)]
fn address<D: Decoder>(d: &mut D) -> Result<[u8; 20], DecodeError> {
    Decode::decode(d)
}

fn signature<D: Decoder>(d: &mut D) -> Result<support::Sig, DecodeError> {
    let sig = RawSignature::decode(d)?;
    let [a, b, c, e] = sig.r;
    Ok(support::Sig([a, b, c, e], sig.s, sig.v))
}
fn timed<D: Decoder>(d: &mut D) -> Result<Timed, DecodeError> {
    Ok(Timed(u64::decode(d)?, signature(d)?))
}
#[inline(never)]
fn row<D: Decoder>(d: &mut D) -> Result<Row, DecodeError> {
    Ok((Addr::decode(d)?.0.0, timed(d)?))
}
