//! Element type of the er sequence of S323 (RE-009-i3923-abci-rmp-serde-wave9):
//! three fields named p, P and c, each left out when empty.
//! Node #115 serializes it at 0x2bbb0b0 (rmp, borrowed Vec writer) and 0x2bbb250 (rmp, second writer).
//! The 32-byte layout read by those bodies: c tag at 0 and value at 8, p at 16, P at 24.
use serde::Serialize;

fn is_zero(v: &u64) -> bool {
    *v == 0
}

#[derive(Serialize)]
pub struct Pc {
    #[serde(skip_serializing_if = "is_zero")]
    pub p: u64,
    #[serde(rename = "P", skip_serializing_if = "is_zero")]
    pub pp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<u64>,
}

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
        let v = Pc { p: 0, pp: 7, c: None };
        assert_eq!(one_named(&v).unwrap(), vec![0x81, 0xa1, b'P', 7]);
        assert_eq!(one_buffered(&v).unwrap(), vec![0x81, 0xa1, b'P', 7]);
        let w = Pc { p: 1, pp: 0, c: Some(2) };
        assert_eq!(compact(&[(5, w)]).unwrap(), vec![0x91, 0x92, 5, 0x92, 1, 2]);
    }
}
