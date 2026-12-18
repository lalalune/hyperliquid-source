use support::{Address, Octet};

fn bytes<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<[u8; 20], DecodeError> {
    d.claim_bytes_read(20)?;
    let mut buf = [0; 20];
    d.reader.take_fixed(&mut buf)?;
    Ok(buf)
}

fn address<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Address, DecodeError> {
    let octets = bytes(d)?.map(Octet);
    Ok(Address(octets.map(|x| x.0)))
}

#[inline(never)]
fn row<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Row, DecodeError> {
    let key = address(d)?;
    Ok((key, read_sig(d)?))
}

#[inline(never)]
fn read_sig<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Vote, DecodeError> {
    let (r, s, v) = Decode::decode(d)?;
    Ok(Vote(r, s, v))
}
