use bincode_fork::*;

type Dec<'a, R> = &'a mut DecoderImpl<R, Configuration>;

pub struct Inner(pub [u8; 20]);
impl Decode for Inner {
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        Ok(Inner(decode_u8_array::<20, _>(d)?))
    }
}

pub struct Addr(pub Inner);
impl Decode for Addr {
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        Ok(Addr(Inner::decode(d)?))
    }
}

pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
fn collect_into_array(
    iter: &mut impl Iterator<Item = Result<u64, DecodeError>>,
) -> Option<Result<[u64; 4], DecodeError>> {
    let mut out = [0; 4];
    let mut n = 0;
    while let Some(next) = iter.next() {
        match next {
            Ok(word) => out[n] = word,
            Err(error) => return Some(Err(error)),
        }
        n += 1;
        if n == 4 {
            return Some(Ok(out));
        }
    }
    None
}

#[inline(never)]
fn limbs(d: Dec<SliceReader<'_>>) -> Result<[u64; 4], DecodeError> {
    if let Err(error) = d.claim_bytes_read(32) {
        return Err(error);
    }

    let mut words = (0..4usize).map(|i| {
        // The first refund folds into the just-completed limit check.
        // The next three reload the mode after each mutable scalar read.
        if i == 0 {
            if let Some(_) = d.config.limit() {
                d.bytes_read -= 8;
            }
        } else if d.config.limit().is_some() {
            d.bytes_read -= 8;
        }
        u64::decode(d)
    });
    collect_into_array(&mut words).unwrap()
}

impl Signature {
    #[inline(never)]
    pub fn decode(d: Dec<SliceReader<'_>>) -> Result<Self, DecodeError> {
        Ok(Signature {
            r: limbs(d)?,
            s: limbs(d)?,
            v: tail(d)?,
        })
    }
}

/// Signature rebuilt field by field from the decoded one.
pub struct FieldSig {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
impl FieldSig {
    pub fn decode(d: Dec<SliceReader<'_>>) -> Result<Self, DecodeError> {
        let x = Signature::decode(d)?;
        Ok(FieldSig {
            r: x.r,
            s: x.s,
            v: x.v,
        })
    }
}

/// Same, with the first limb group moved limb by limb.
pub struct LimbSig {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
impl LimbSig {
    pub fn decode(d: Dec<SliceReader<'_>>) -> Result<Self, DecodeError> {
        let x = Signature::decode(d)?;
        let [a, b, c, e] = x.r;
        Ok(LimbSig {
            r: [a, b, c, e],
            s: x.s,
            v: x.v,
        })
    }
}

#[repr(C)]
pub struct Timed<S> {
    pub n: u64,
    pub sig: S,
}
impl Timed<LimbSig> {
    pub fn decode(d: Dec<SliceReader<'_>>) -> Result<Self, DecodeError> {
        Ok(Timed {
            n: u64::decode(d)?,
            sig: LimbSig::decode(d)?,
        })
    }
}

#[repr(C)]
pub struct Rec<T> {
    pub a: Addr,
    pub rest: T,
}

macro_rules! case {
    ($name:ident, $t:ty) => {
        #[no_mangle]
        #[inline(never)]
        pub fn $name(
            d: &mut DecoderImpl<SliceReader<'_>, Configuration>,
        ) -> Result<Rec<$t>, DecodeError> {
            Ok(Rec {
                a: Addr::decode(d)?,
                rest: <$t>::decode(d)?,
            })
        }
    };
}

case!(addr_sig, FieldSig);
case!(addr_u64_sig, Timed<LimbSig>);
#[inline]
fn tail<R: Reader>(d: Dec<R>) -> Result<u8, DecodeError> {
    d.claim_bytes_read(1)?;
    if let Some(buf) = d.reader.peek_read(1) {
        let byte = buf[0];
        d.reader.consume(1);
        Ok(byte)
    } else {
        let mut bytes = [0u8; 1];
        d.reader.read(&mut bytes)?;
        Ok(bytes[0])
    }
}
