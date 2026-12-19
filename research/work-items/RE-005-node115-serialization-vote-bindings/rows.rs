use bincode_fork::*;
pub struct Vote(pub [u64; 4], pub [u64; 4], pub u8);
pub struct Addr(pub Address);
pub struct Timed(pub u64, pub Vote);
#[repr(transparent)]
pub struct Octet(pub u8);
pub struct Address(pub [Octet; 20]);
type D<R> = DecoderImpl<R, Configuration>;
fn bytes<R: Reader>(d: &mut D<R>) -> Result<[u8; 20], DecodeError> {
    d.claim_bytes_read(20)?;
    let mut b = [0; 20];
    d.reader.take_fixed(&mut b)?;
    Ok(b)
}
fn key<R: Reader>(d: &mut D<R>) -> Result<Address, DecodeError> {
    Ok(Address(bytes(d)?.map(Octet)))
}
#[inline(never)]
fn address<R: Reader>(d: &mut D<R>) -> Result<Address, DecodeError> {
    key(d)
}
#[inline(always)]
fn vote<R: Reader>(d: &mut D<R>) -> Result<Vote, DecodeError> {
    let (r, s, v) = Decode::decode(d)?;
    Ok(Vote(r, s, v))
}
#[inline(never)]
fn signature<R: Reader>(d: &mut D<R>) -> Result<Vote, DecodeError> {
    vote(d)
}
#[inline(never)]
fn timed<R: Reader>(d: &mut D<R>) -> Result<Timed, DecodeError> {
    Ok(Timed(u64::decode(d)?, vote(d)?))
}
fn addr<R: Reader>(d: &mut D<R>) -> Result<Addr, DecodeError> {
    Ok(Addr(address(d)?))
}
#[inline(never)]
fn proof<R: Reader>(d: &mut D<R>) -> Result<(Addr, Vote), DecodeError> {
    Ok((addr(d)?, vote(d)?))
}
#[inline(never)]
fn qc_row<R: Reader>(d: &mut D<R>) -> Result<(Address, Vote), DecodeError> {
    Ok((key(d)?, signature(d)?))
}
#[inline(never)]
fn timeout_row<R: Reader>(d: &mut D<R>) -> Result<(Address, Timed), DecodeError> {
    Ok((key(d)?, timed(d)?))
}
fn main() {
    std::hint::black_box(bincode_fork::slow_paths());
    std::hint::black_box([
        address::<SliceReader> as *const (),
        signature::<SliceReader> as *const (),
        timed::<SliceReader> as *const (),
        qc_row::<SliceReader> as *const (),
        timeout_row::<SliceReader> as *const (),
        proof::<SliceReader> as *const (),
    ]);
}
