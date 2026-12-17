//! Nine-field state record into a Vec<u8>: node 115 0x4e09fe0.
use size_model::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub mod m_num1 {
    use super::*;
    #[repr(C)] pub struct Num1(pub usize);
    impl Encode for Num1 { fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_usize(e.writer(), self.0)?; Ok(()) } }
}
pub mod m_elem {
    use super::*;
    #[repr(C)] pub struct Elem32(pub [u64; 4]);
    impl Encode for Elem32 { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(1)) } }
}
pub mod m_vec64 {
    use super::*;
    #[repr(C)] pub struct Vec64(pub [u64; 3]);
    impl Encode for Vec64 { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(2)) } }
}
pub mod m_set {
    use super::*;
    #[repr(C)] pub struct AddrSetRaw(pub [u64; 3]);
    impl Encode for AddrSetRaw { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(3)) } }
}
pub mod m_map {
    use super::*;
    pub enum SmallOrLarge { Small(VecDeque<[u8; 32]>), Large(BTreeMap<[u8; 20], [u8; 12]>) }
    #[inline(never)] fn enc_small<E: Encoder>(m: &VecDeque<[u8; 32]>, e: &mut E) -> Res { black_box(m); varint_u64(e.writer(), black_box(4)) }
    #[inline(never)] fn enc_large<E: Encoder>(m: &BTreeMap<[u8; 20], [u8; 12]>, e: &mut E) -> Res { black_box(m); varint_u64(e.writer(), black_box(5)) }
    impl Encode for SmallOrLarge {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match self { SmallOrLarge::Small(m) => enc_small(m, e), SmallOrLarge::Large(m) => enc_large(m, e) }
        }
    }
}
pub mod m_opt {
    use super::*;
    pub struct OptWrap<T>(pub Option<T>);
    impl<T: Encode> Encode for OptWrap<T> {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match &self.0 { None => 0u8.encode(e), Some(v) => { 1u8.encode(e)?; v.encode(e)?; Ok(()) } }
        }
    }
}
pub mod m_state {
    use super::{m_num1::*, m_elem::*, m_vec64::*, m_set::*, m_map::*, m_opt::*, *};
    #[repr(C)]
    pub struct StateRecord {
        pub elems: MyVec<Elem32>, pub vec64: Vec64, pub opt_map: OptWrap<SmallOrLarge>,
        pub tail: Tail<AddrSetRaw>, pub num_a: Num1, pub set_c: AddrSetRaw,
    }
    impl Encode for StateRecord {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.num_a.encode(e)?; self.elems.encode(e)?; self.vec64.encode(e)?; self.set_c.encode(e)?;
            self.opt_map.encode(e)?; self.tail.encode(e)?; Ok(())
        }
    }
    #[repr(C)]
    pub struct NegStateFlat {
        pub elems: MyVec<Elem32>, pub vec64: Vec64, pub opt_map: OptWrap<SmallOrLarge>,
        pub set_a: AddrSetRaw, pub set_b: AddrSetRaw, pub num_b: usize, pub flag: u8, pub _pad: [u8; 7],
        pub num_a: Num1, pub set_c: AddrSetRaw,
    }
    impl Encode for NegStateFlat {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.num_a.encode(e)?; self.elems.encode(e)?; self.vec64.encode(e)?; self.set_c.encode(e)?;
            self.opt_map.encode(e)?; self.set_a.encode(e)?; self.set_b.encode(e)?; self.num_b.encode(e)?; self.flag.encode(e)?; Ok(())
        }
    }
}
#[inline(never)] pub fn go(x: &m_state::StateRecord, e: &mut Sizer) -> Res { x.encode(e) }
#[inline(never)] pub fn go_neg(x: &m_state::NegStateFlat, e: &mut Sizer) -> Res { x.encode(e) }
pub mod u1 { use super::{m_set::*, *}; #[inline(never)] pub fn f() { black_box(<Tail<AddrSetRaw> as Encode>::encode::<Sizer> as fn(&Tail<AddrSetRaw>, &mut Sizer) -> Res); } }
pub mod u2 { use super::{m_elem::*, *}; #[inline(never)] pub fn f() { black_box(<MyVec<Elem32> as Encode>::encode::<Sizer> as fn(&MyVec<Elem32>, &mut Sizer) -> Res); } }
pub mod u3 { use super::{m_map::*, m_opt::*, *}; #[inline(never)] pub fn f() { black_box(<OptWrap<SmallOrLarge> as Encode>::encode::<Sizer> as fn(&OptWrap<SmallOrLarge>, &mut Sizer) -> Res); } }
#[cfg(neg)] #[inline(never)] pub fn gon(x: &m_state::NegStateFlat, e: &mut Vecer) -> Res { x.encode(e) }
#[inline(never)] pub fn gov(x: &m_state::StateRecord, e: &mut Vecer) -> Res { x.encode(e) }
pub mod u4 { use super::{m_map::*, m_elem::*, m_set::*, m_opt::*, *};
#[inline(never)] pub fn f(v: &mut Vec<u64>, n: usize) { v.reserve(n); black_box(<Tail<AddrSetRaw> as Encode>::encode::<Vecer> as fn(&Tail<AddrSetRaw>, &mut Vecer) -> Res); black_box(<MyVec<Elem32> as Encode>::encode::<Vecer> as fn(&MyVec<Elem32>, &mut Vecer) -> Res); black_box(<OptWrap<SmallOrLarge> as Encode>::encode::<Vecer> as fn(&OptWrap<SmallOrLarge>, &mut Vecer) -> Res); } }
fn main() { black_box(go as *const ()); black_box(gov as *const ()); #[cfg(neg)] black_box(gon as *const ()); u1::f(); u2::f(); u3::f(); u4::f(&mut vec![], std::env::args().count()); }
