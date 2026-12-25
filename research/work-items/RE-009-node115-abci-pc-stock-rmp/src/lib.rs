//! Writers of the S323 er element (RE-009-i3923-abci-rmp-serde-wave9), same roots as RE-002-node115-deps-pc-serialize.
//! The element type lives in its own crate (types/), so its Serialize instances and the rmp-serde
//! serializer instances are both generic upstream code for this crate.
//! Node #115 serializes it at 0x2bbb0b0 (rmp, borrowed Vec writer) and 0x2bbb250 (rmp, owned Vec writer).
pub use pc_types::Pc;
use serde::Serialize;
use std::num::NonZeroU64;

/// (key, element) pairs as the sequence writer 0x223a070 reads them (stride 48, key at 40).
#[inline(never)]
pub fn named(v: &[(u64, Pc)]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(v)
}

#[inline(never)]
pub fn compact(v: &[(u64, Pc)]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(v)
}

#[inline(never)]
pub fn one_named(v: &Pc) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(v)
}

#[inline(never)]
pub fn one_buffered(v: &Pc) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s)?;
    Ok(s.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_fields_are_left_out() {
        let v = Pc { p: None, pp: NonZeroU64::new(7), c: None };
        assert_eq!(one_named(&v).unwrap(), vec![0x81, 0xa1, b'P', 7]);
        assert_eq!(one_buffered(&v).unwrap(), vec![0x81, 0xa1, b'P', 7]);
        let w = Pc { p: NonZeroU64::new(1), pp: None, c: Some(2) };
        assert_eq!(compact(&[(5, w)]).unwrap(), vec![0x91, 0x92, 5, 0x92, 1, 2]);
    }
}
