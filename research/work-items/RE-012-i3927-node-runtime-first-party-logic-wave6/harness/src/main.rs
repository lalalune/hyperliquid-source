#![forbid(unsafe_code)]
use dep::{
    decode_f64_with_marker, keep_box_dyn_enum, touch_arc_c, ArcPayloadC, Marker, RmpErr, RmpReader,
};
use dep_box::{keep_btree_unw, keep_three_way_box_dyn};
use std::any::Any;
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// 1. 0x5656770 (326 B): Duration RMP deserialize entry with peeked/byte marker + finite >= 0.0 guard
pub static EOF_SENTINEL: u64 = 0x1234_5678;

#[inline(never)]
pub fn err_custom(msg: &str) -> RmpErr {
    black_box(msg);
    black_box(RmpErr::V1([0; 3]))
}

#[inline]
fn next_marker(r: &mut RmpReader<'_>) -> Result<Marker, RmpErr> {
    if let Some(m) = r.peeked.take() {
        return Ok(m);
    }
    match r.slice.split_first() {
        Some((&b, rest)) => {
            r.slice = rest;
            Ok(Marker::from_u8(b))
        }
        None => Err(RmpErr::V0(&EOF_SENTINEL)),
    }
}

#[inline(never)]
pub fn deser_duration_entry(r: &mut RmpReader<'_>) -> Result<f64, RmpErr> {
    let res = match next_marker(r) {
        Ok(m) => decode_f64_with_marker(r, m),
        Err(e) => Err(e),
    };
    let v = res?;
    if v.is_finite() && v >= 0.0 {
        Ok(v)
    } else {
        Err(err_custom("invalid Duration"))
    }
}

// 2. 0x5a4e610, 0x2c9b050, 0x2ab5f90, 0x5636e60 (4x138 B): Vec72Niche
pub struct BigNicheVariant {
    pub v: Option<Vec<()>>,
    pub extra: [u64; 4],
}
impl Drop for BigNicheVariant {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
pub enum Vec72Niche {
    Pair(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Other(BigNicheVariant),
    BigBox(Box<[u8; 0x1830]>),
}

// 3. 0x5a4e770, 0x2c9b1b0 (2x132 B): Box376OrArc
pub struct UnwindDrop352(pub [u64; 44]);
impl Drop for UnwindDrop352 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct Big376 {
    pub v: Vec<[u64; 4]>,
    pub inner: UnwindDrop352,
}
pub enum Box376OrArc {
    Boxed([u64; 4], Box<Big376>),
    Shared([u64; 4], Arc<ArcPayloadC>),
}

// 4. 0x5a51670 (124 B): Arr3Big608
pub struct UnwindDrop608(pub [u64; 76]);
impl Drop for UnwindDrop608 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
pub struct UnwindDropTail(pub [u64; 4]);
impl Drop for UnwindDropTail {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}
#[repr(C)]
pub struct Arr3Big608 {
    pub a: UnwindDrop608,
    pub b: UnwindDrop608,
    pub c: UnwindDrop608,
    pub tail: UnwindDropTail,
}

// 5. 0x5a50110 (94 B): Vec32MidTail
#[repr(C)]
pub struct Vec32MidTail {
    pub v: Vec<[u64; 4]>,
    pub mid: UnwindDrop352,
    pub tail: UnwindDropTail,
}

// 6. 0x5a509e0 (45 B): Vec32Tail
pub struct NounwindDropTail(pub [u64; 4]);
impl Drop for NounwindDropTail {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
#[repr(C)]
pub struct Vec32Tail {
    pub pad: [u64; 2],
    pub v: Vec<u32>,
    pub tail: NounwindDropTail,
}

// 7 & 8. 0x5a51500 & 0x5a51530 (2x43 B): NicheVec80 & NicheVec41
pub struct NounwindDrop16(pub [u64; 2]);
impl Drop for NounwindDrop16 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
pub enum NicheVec80 {
    V(Vec<[u64; 10]>),
    Other(NounwindDrop16),
}
pub enum NicheVec41 {
    V(Vec<[u8; 41]>),
    Other(NounwindDrop16),
}

#[inline(never)]
pub fn keep_vec72_niche(x: Vec72Niche) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_box376_or_arc(x: Box376OrArc) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_arr3_big608(x: Arr3Big608) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_vec32_mid_tail(x: Vec32MidTail) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_vec32_tail(x: Vec32Tail) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_niche_vec80(x: NicheVec80) -> Box<dyn Any> {
    Box::new(x)
}
#[inline(never)]
pub fn keep_niche_vec41(x: NicheVec41) -> Box<dyn Any> {
    Box::new(x)
}

fn main() {
    black_box(deser_duration_entry as *const () as usize);
    black_box(err_custom as *const () as usize);
    black_box(decode_f64_with_marker as *const () as usize);
    black_box(keep_box_dyn_enum as *const () as usize);
    black_box(keep_three_way_box_dyn as *const () as usize);
    black_box(keep_btree_unw as *const () as usize);
    black_box(touch_arc_c as *const () as usize);
    black_box(keep_vec72_niche as *const () as usize);
    black_box(keep_box376_or_arc as *const () as usize);
    black_box(keep_arr3_big608 as *const () as usize);
    black_box(keep_vec32_mid_tail as *const () as usize);
    black_box(keep_vec32_tail as *const () as usize);
    black_box(keep_niche_vec80 as *const () as usize);
    black_box(keep_niche_vec41 as *const () as usize);
}

#[cfg(test)]
mod tests {
    use super::*;
    use dep::{BoxDynEnumWrap, BoxDynInner};
    use dep_box::ThreeWayBoxDyn;
    use std::collections::BTreeMap;

    #[test]
    fn marker_decoding_and_eof_guard_behave_as_expected() {
        assert_eq!(Marker::from_u8(0x00), Marker::FixPos(0));
        assert_eq!(Marker::from_u8(0x7f), Marker::FixPos(127));
        assert_eq!(Marker::from_u8(0x83), Marker::FixMap(3));
        assert_eq!(Marker::from_u8(0x92), Marker::FixArray(2));
        assert_eq!(Marker::from_u8(0xa5), Marker::FixStr(5));
        assert_eq!(Marker::from_u8(0xcb), Marker::F64);
        assert_eq!(Marker::from_u8(0xff), Marker::FixNeg(-1));

        let mut empty = RmpReader {
            pad: [0; 2],
            slice: &[],
            peeked: None,
        };
        assert!(matches!(deser_duration_entry(&mut empty), Err(RmpErr::V0(_))));

        let mut peeked = RmpReader {
            pad: [0; 2],
            slice: &[],
            peeked: Some(Marker::F64),
        };
        assert_eq!(deser_duration_entry(&mut peeked).ok(), Some(0.0));
        assert_eq!(peeked.peeked, None);

        let mut from_slice = RmpReader {
            pad: [0; 2],
            slice: &[0xcb, 0x01],
            peeked: None,
        };
        assert_eq!(deser_duration_entry(&mut from_slice).ok(), Some(0.0));
        assert_eq!(from_slice.slice, &[0x01]);
    }

    #[test]
    fn drop_layouts_match_target_offsets_and_drop_cleanly() {
        assert_eq!(std::mem::size_of::<Big376>(), 0x178);
        assert_eq!(std::mem::size_of::<UnwindDrop608>(), 0x260);
        assert_eq!(std::mem::size_of::<NicheVec80>(), 24);
        assert_eq!(std::mem::size_of::<NicheVec41>(), 24);

        drop(keep_box_dyn_enum(BoxDynEnumWrap {
            pad: 0,
            inner: BoxDynInner::C(Box::new(42u64)),
        }));
        drop(keep_three_way_box_dyn(ThreeWayBoxDyn::Pair(
            BTreeMap::new(),
            BTreeMap::new(),
        )));
        drop(keep_three_way_box_dyn(ThreeWayBoxDyn::Boxed(Box::new(7u64))));
        drop(keep_vec72_niche(Vec72Niche::Pair(vec![[1; 9]], vec![[2; 9]])));
        drop(keep_vec72_niche(Vec72Niche::BigBox(Box::new([0u8; 0x1830]))));
        drop(keep_box376_or_arc(Box376OrArc::Boxed(
            [0; 4],
            Box::new(Big376 {
                v: vec![[3; 4]],
                inner: UnwindDrop352([0; 44]),
            }),
        )));
        drop(keep_box376_or_arc(Box376OrArc::Shared(
            [0; 4],
            Arc::new(ArcPayloadC([4; 6])),
        )));
    }

    #[test]
    fn niche_and_composite_drops_execute_all_arms() {
        drop(keep_arr3_big608(Arr3Big608 {
            a: UnwindDrop608([0; 76]),
            b: UnwindDrop608([0; 76]),
            c: UnwindDrop608([0; 76]),
            tail: UnwindDropTail([0; 4]),
        }));
        drop(keep_vec32_mid_tail(Vec32MidTail {
            v: vec![[5; 4]],
            mid: UnwindDrop352([0; 44]),
            tail: UnwindDropTail([0; 4]),
        }));
        drop(keep_vec32_tail(Vec32Tail {
            pad: [0; 2],
            v: vec![1, 2, 3],
            tail: NounwindDropTail([0; 4]),
        }));
        drop(keep_niche_vec80(NicheVec80::V(vec![[0; 10]])));
        drop(keep_niche_vec80(NicheVec80::Other(NounwindDrop16([0; 2]))));
        drop(keep_niche_vec41(NicheVec41::V(vec![[0; 41]])));
        drop(keep_niche_vec41(NicheVec41::Other(NounwindDrop16([0; 2]))));
    }
}
