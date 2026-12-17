#![forbid(unsafe_code)]
use bincode_fork::*;
type Dec<'a, R> = &'a mut DecoderImpl<R, Configuration>;
pub struct Input<'a>(pub &'a [u8]);

impl Reader for Input<'_> {
    #[inline(always)]
    fn read(&mut self, dst: &mut [u8]) -> Result<(), DecodeError> {
        if dst.len() > self.0.len() {
            return Err(DecodeError::UnexpectedEnd {
                additional: dst.len() - self.0.len(),
            });
        }
        let (head, tail) = self.0.split_at(dst.len());
        self.0 = tail;
        dst.copy_from_slice(head);
        Ok(())
    }
}

#[repr(transparent)]
pub struct Octet(pub u8);

pub struct Address(pub [Octet; 20]);

fn bytes<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<[u8; 20], DecodeError> {
    d.claim_bytes_read(20)?;
    let mut buf = [0; 20];
    d.reader.read(&mut buf)?;
    Ok(buf)
}

impl Decode for Address {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        let buf = bytes(d)?;
        Ok(Self(buf.map(Octet)))
    }
}

pub struct Sig(pub [u64; 4], pub [u64; 4], pub u8);
pub struct Timed(pub u64, pub Sig);
#[inline(never)]
fn limbs<R: Reader>(d: Dec<R>) -> Result<[u64; 4], DecodeError> {
    d.claim_bytes_read(32)?;
    let mut b = [0; 4];
    for x in &mut b {
        if d.config.limit().is_some() {
            d.bytes_read -= 8;
        }
        *x = u64::decode(d)?;
    }
    Ok(b)
}
impl Decode for Sig {
    #[inline(never)]
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        let r = limbs(d)?;
        let s = limbs(d)?;
        d.claim_bytes_read(1)?;
        let mut b = [0];
        d.reader.read(&mut b)?;
        Ok(Self(r, s, b[0]))
    }
}
impl Decode for Timed {
    #[inline(never)]
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        Ok(Self(u64::decode(d)?, Sig::decode(d)?))
    }
}

#[inline(never)]
fn vote<R: Reader, T: Decode>(d: Dec<R>) -> Result<(Address, T), DecodeError> {
    Ok((Address::decode(d)?, T::decode(d)?))
}
fn main() {
    std::hint::black_box(Address::decode::<Input> as *const ());
    std::hint::black_box(vote::<Input, Sig> as *const ());
    std::hint::black_box(vote::<Input, Timed> as *const ());
}
