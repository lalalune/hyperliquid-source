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

/// Stand-in for the out-of-line signature decoder (#115 0x2cd7830). Only its call and its
/// 72-byte result layout matter here; its own body is covered by RE-008 packets.
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
#[inline(never)]
fn limbs<R: Reader>(d: Dec<R>) -> Result<[u64; 4], DecodeError> {
    Ok([u64::decode(d)?, u64::decode(d)?, u64::decode(d)?, u64::decode(d)?])
}
impl Decode for Signature {
    #[inline(never)]
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        Ok(Signature { r: limbs(d)?, s: limbs(d)?, v: u8::decode(d)? })
    }
}

/// Signature rebuilt field by field from the decoded one.
pub struct FieldSig {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
impl Decode for FieldSig {
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        let x = Signature::decode(d)?;
        Ok(FieldSig { r: x.r, s: x.s, v: x.v })
    }
}

/// Same, with the first limb group moved limb by limb.
pub struct LimbSig {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
impl Decode for LimbSig {
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        let x = Signature::decode(d)?;
        let [a, b, c, e] = x.r;
        Ok(LimbSig { r: [a, b, c, e], s: x.s, v: x.v })
    }
}

#[repr(C)]
pub struct Timed<S> {
    pub n: u64,
    pub sig: S,
}
impl<S: Decode> Decode for Timed<S> {
    fn decode<R: Reader>(d: Dec<R>) -> Result<Self, DecodeError> {
        Ok(Timed { n: u64::decode(d)?, sig: S::decode(d)? })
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
        pub fn $name(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<Rec<$t>, DecodeError> {
            Ok(Rec { a: Addr::decode(d)?, rest: <$t>::decode(d)? })
        }
    };
}

case!(addr_sig, FieldSig);
case!(addr_u64_sig, Timed<LimbSig>);
// Negative controls.
case!(neg_addr_whole_sig, Signature);
case!(neg_addr_limb_sig, LimbSig);
case!(neg_addr_u64_whole_sig, Timed<Signature>);
case!(neg_addr_u64_field_sig, Timed<FieldSig>);
