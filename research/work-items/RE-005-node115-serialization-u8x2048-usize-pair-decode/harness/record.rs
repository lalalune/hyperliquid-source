//! Independent model of node #115 0x5968840: a record of two usize fields and a newtype over [u8; 2048].
use bincode_fork::*;

type Dec<'a, X> = &'a mut DecoderImpl<X, Configuration>;
type SliceDec<'a> = DecoderImpl<SliceReader<'a>, Configuration>;

pub struct Bytes(pub [u8; 2048]);
impl Decode for Bytes {
    fn decode<X: Reader>(d: Dec<X>) -> Result<Self, DecodeError> {
        Ok(Bytes(decode_u8_array::<2048, _>(d)?))
    }
}

/// `repr(C)` fixes the observed layout: bytes at +0, the two integers at +0x800 and +0x808.
#[repr(C)]
pub struct Record {
    pub bytes: Bytes,
    pub first: usize,
    pub second: usize,
}

#[no_mangle]
#[inline(never)]
pub fn record(d: &mut SliceDec<'_>) -> Result<Record, DecodeError> {
    Ok(Record { first: usize::decode(d)?, second: usize::decode(d)?, bytes: Bytes::decode(d)? })
}

// Negative controls.
#[repr(C)]
pub struct Raw {
    pub bytes: [u8; 2048],
    pub first: usize,
    pub second: usize,
}

#[no_mangle]
#[inline(never)]
pub fn neg_no_newtype(d: &mut SliceDec<'_>) -> Result<Raw, DecodeError> {
    Ok(Raw { first: usize::decode(d)?, second: usize::decode(d)?, bytes: decode_u8_array::<2048, _>(d)? })
}

pub struct Outer(pub Bytes);
impl Decode for Outer {
    fn decode<X: Reader>(d: Dec<X>) -> Result<Self, DecodeError> {
        Ok(Outer(Bytes::decode(d)?))
    }
}

#[repr(C)]
pub struct Nested {
    pub bytes: Outer,
    pub first: usize,
    pub second: usize,
}

#[no_mangle]
#[inline(never)]
pub fn neg_two_newtypes(d: &mut SliceDec<'_>) -> Result<Nested, DecodeError> {
    Ok(Nested { first: usize::decode(d)?, second: usize::decode(d)?, bytes: Outer::decode(d)? })
}

#[no_mangle]
#[inline(never)]
pub fn neg_swapped_fields(d: &mut SliceDec<'_>) -> Result<Record, DecodeError> {
    Ok(Record { second: usize::decode(d)?, first: usize::decode(d)?, bytes: Bytes::decode(d)? })
}
