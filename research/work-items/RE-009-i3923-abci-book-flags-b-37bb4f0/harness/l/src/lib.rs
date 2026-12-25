#![forbid(unsafe_code)]
//! Clean-room reconstruction of Node #115 ABCI `BookFlags.b` field serializer (`0x37bb4f0..0x37bb695`, 421 B).

use serde::{Serialize, Serializer};
use std::hint::black_box;
use std::num::NonZeroU64;

/// 72-byte optional sub-record (`er`) with non-zero niche at byte offset `+0x30`
/// (giving `Option<Er72>` discriminant test at `InnerB + 0x40 == 0`).
#[repr(C)]
pub struct Er72 {
    pub a: [u64; 6],
    pub tag: NonZeroU64,
    pub b: [u64; 2],
}

impl Serialize for Er72 {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(6))?;
        for x in &self.a {
            seq.serialize_element(x)?;
            seq.serialize_element(&self.b[0])?;
            seq.serialize_element(&self.tag)?;
        }
        seq.end()
    }
}

/// 88-byte `BookFlags.b` record with two `skip_serializing_if = "Option::is_none"` fields (`e`, `er`).
#[derive(Serialize)]
#[repr(C)]
pub struct InnerB {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub er: Option<Er72>,
}

/// Surrounding `BookFlags` shape triggering `rmp_serde::encode::Compound::serialize_field("b", &self.b)`.
#[derive(Serialize)]
pub struct BookFlagsMin {
    pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64,
    pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64,
    pub p: f64, pub n: f64,
    pub b: InnerB,
    pub g1: u64, pub g2: u64, pub g3: u64, pub g4: u64, pub g5: u64,
}

#[derive(Serialize)]
pub struct ExtraRec {
    pub a: u64, pub b: [u64; 2], pub c: u64, pub d: u64, pub e: u64,
    pub x: f64, pub y: f64, pub z: f64,
}

fn pin_borrowed() {
    type BSer = &'static mut rmp_serde::Serializer<&'static mut Vec<u8>>;
    black_box(<BSer as Serializer>::serialize_f64 as fn(BSer, f64) -> Result<(), rmp_serde::encode::Error>);
    black_box(<BSer as Serializer>::serialize_some::<Er72> as fn(BSer, &Er72) -> Result<(), rmp_serde::encode::Error>);
    black_box(BookFlagsMin::serialize::<BSer> as fn(&BookFlagsMin, BSer) -> Result<(), rmp_serde::encode::Error>);
    black_box(ExtraRec::serialize::<BSer> as fn(&ExtraRec, BSer) -> Result<(), rmp_serde::encode::Error>);
}

#[inline(never)]
fn none<T>() -> Option<T> {
    black_box(None)
}

pub fn exercise() {
    pin_borrowed();
    if let Some(v) = none::<BookFlagsMin>() {
        let _ = black_box(rmp_serde::to_vec_named(&v));
        let _ = black_box(rmp_serde::to_vec(&v));
    }
    if let Some(v) = none::<ExtraRec>() {
        let _ = black_box(rmp_serde::to_vec_named(&v));
        let _ = black_box(rmp_serde::to_vec(&v));
    }
    if let Some(v) = none::<Option<f64>>() {
        let _ = black_box(rmp_serde::to_vec_named(&v));
        let _ = black_box(rmp_serde::to_vec(&v));
    }
    if let Some(v) = none::<Option<Er72>>() {
        let _ = black_box(rmp_serde::to_vec_named(&v));
        let _ = black_box(rmp_serde::to_vec(&v));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout_matches_node115_book_flags_b() {
        assert_eq!(size_of::<Er72>(), 72);
        assert_eq!(size_of::<Option<Er72>>(), 72);
        assert_eq!(size_of::<InnerB>(), 88);
        assert_eq!(offset_of!(InnerB, e), 0);
        assert_eq!(offset_of!(InnerB, er), 16);
        assert_eq!(offset_of!(Er72, tag), 48);
    }

    #[test]
    fn skip_serializing_if_encodes_exact_field_count() {
        let empty = InnerB { e: None, er: None };
        assert_eq!(rmp_serde::to_vec_named(&empty).unwrap(), vec![0x80]); // fixmap(0)
        assert_eq!(rmp_serde::to_vec(&empty).unwrap(), vec![0x90]); // fixarray(0)

        let only_e = InnerB { e: Some(1.5), er: None };
        let named_e = rmp_serde::to_vec_named(&only_e).unwrap();
        assert_eq!(named_e[0], 0x81); // fixmap(1)
        assert_eq!(&named_e[1..3], &[0xa1, b'e']);
        assert_eq!(named_e[3], 0xcb); // float64 marker

        let only_er = InnerB {
            e: None,
            er: Some(Er72 { a: [1, 2, 3, 4, 5, 6], tag: NonZeroU64::new(7).unwrap(), b: [8, 9] }),
        };
        let named_er = rmp_serde::to_vec_named(&only_er).unwrap();
        assert_eq!(named_er[0], 0x81); // fixmap(1)
        assert_eq!(&named_er[1..4], &[0xa2, b'e', b'r']);

        let both = InnerB {
            e: Some(2.0),
            er: Some(Er72 { a: [0; 6], tag: NonZeroU64::new(1).unwrap(), b: [0, 0] }),
        };
        let named_both = rmp_serde::to_vec_named(&both).unwrap();
        assert_eq!(named_both[0], 0x82); // fixmap(2)
    }
}
