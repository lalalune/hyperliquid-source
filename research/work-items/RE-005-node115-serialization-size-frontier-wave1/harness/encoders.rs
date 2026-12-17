//! Node #115 size-counting encoders: 0x2a01180, 0x24e82a0, 0x542c500, and 0x4e09dd0.
use size_model::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub mod chunk {
    use super::*;
    #[repr(C)]
    pub struct Chunk { pub bytes: [u8; 2048], pub first: u64, pub second: u64 }
    impl Encode for Chunk {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.first.encode(e)?; self.second.encode(e)?; e.writer().write(&self.bytes)?; Ok(())
        }
    }
    #[repr(C)]
    pub struct ThreeChunks { pub a: Chunk, pub b: Chunk, pub c: Chunk }
    #[repr(C)]
    pub struct NegChunkForward { pub bytes: [u8; 2048], pub first: u64, pub second: u64 }
    impl Encode for NegChunkForward {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.first.encode(e)?; self.second.encode(e)?; e.writer().write(&self.bytes)
        }
    }
    #[repr(C)]
    pub struct NegThreeChunks { pub a: NegChunkForward, pub b: NegChunkForward, pub c: NegChunkForward }
}

pub mod deque_sig {
    use super::*;
    #[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct InlineAddr(pub [u8; 20]);
    impl Encode for InlineAddr {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e)?; Ok(()) }
    }
    #[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct PlainAddr(pub [u8; 20]);
    impl Encode for PlainAddr {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e) }
    }
    #[repr(C)]
    pub struct LimbSig { pub r: Limbs<u64>, pub s: Limbs<u64>, pub v: u8 }
    impl Encode for LimbSig {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res { Fields { v: &self.v, s: self.s, r: self.r }.encode(e) }
    }
}

pub mod set_rec {
    use super::*;
    #[repr(C)] pub struct Number(pub usize);
    impl Encode for Number { fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e)?; Ok(()) } }
    #[repr(C)] pub struct PlainNumber(pub usize);
    impl Encode for PlainNumber { fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e) } }
}

pub mod state_rec {
    use super::*;
    #[repr(C)] pub struct Num1(pub usize);
    impl Encode for Num1 { fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_usize(e.writer(), self.0)?; Ok(()) } }
    #[repr(C)] pub struct Elem32(pub [u64; 4]);
    impl Encode for Elem32 { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(1)) } }
    #[repr(C)] pub struct Vec64(pub [u64; 3]);
    impl Encode for Vec64 { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(2)) } }
    #[repr(C)] pub struct AddrSetRaw(pub [u64; 3]);
    impl Encode for AddrSetRaw { #[inline(never)] fn encode<E: Encoder>(&self, e: &mut E) -> Res { black_box(&self.0); varint_u64(e.writer(), black_box(3)) } }
    pub enum SmallOrLarge { Small(VecDeque<[u8; 32]>), Large(BTreeMap<[u8; 20], [u8; 12]>) }
    #[inline(never)] fn enc_small<E: Encoder>(m: &VecDeque<[u8; 32]>, e: &mut E) -> Res { black_box(m); varint_u64(e.writer(), black_box(4)) }
    #[inline(never)] fn enc_large<E: Encoder>(m: &BTreeMap<[u8; 20], [u8; 12]>, e: &mut E) -> Res { black_box(m); varint_u64(e.writer(), black_box(5)) }
    impl Encode for SmallOrLarge {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match self { SmallOrLarge::Small(m) => enc_small(m, e), SmallOrLarge::Large(m) => enc_large(m, e) }
        }
    }
    pub struct OptWrap<T>(pub Option<T>);
    impl<T: Encode> Encode for OptWrap<T> {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            match &self.0 { None => 0u8.encode(e), Some(v) => { 1u8.encode(e)?; v.encode(e)?; Ok(()) } }
        }
    }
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

pub mod entry {
    use super::{chunk::*, deque_sig::*, set_rec::*, state_rec::*, *};
    #[no_mangle] #[inline(never)]
    pub fn three_chunks(x: &ThreeChunks, e: &mut Sizer) -> Res { x.a.encode(e)?; x.b.encode(e)?; x.c.encode(e)?; Ok(()) }
    #[inline(never)]
    pub fn deque_peek(x: &DequePeek<(InlineAddr, LimbSig)>, e: &mut Sizer) -> Res { x.encode(e) }
    #[inline(never)]
    pub fn set_record(x: &Record<Number, Set<InlineAddr>>, e: &mut Sizer) -> Res { x.encode(e) }
    #[inline(never)]
    pub fn state_record(x: &StateRecord, e: &mut Sizer) -> Res { x.encode(e) }

    // Negative controls.
    #[no_mangle] #[inline(never)]
    pub fn neg_three_chunks_fwd(x: &NegThreeChunks, e: &mut Sizer) -> Res { x.a.encode(e)?; x.b.encode(e)?; x.c.encode(e) }
    #[no_mangle] #[inline(never)]
    pub fn neg_deque_plain(x: &VecDeque<(InlineAddr, LimbSig)>, e: &mut Sizer) -> Res {
        length_ordered(e, x.len())?;
        for item in x.iter() { item.encode(e)?; }
        Ok(())
    }
    #[inline(never)]
    pub fn neg_set_plain_num(x: &Record<PlainNumber, Set<InlineAddr>>, e: &mut Sizer) -> Res { x.encode(e) }
    #[inline(never)]
    pub fn neg_state_flat(x: &NegStateFlat, e: &mut Sizer) -> Res { x.encode(e) }
}

pub mod uses {
    use super::{chunk::*, deque_sig::*, set_rec::*, state_rec::*, *};
    fn u<T: Encode>() { black_box(<T as Encode>::encode::<Sizer> as fn(&T, &mut Sizer) -> Res); }
    #[inline(never)]
    pub fn all() {
        u::<Chunk>(); u::<InlineAddr>(); u::<PlainAddr>(); u::<LimbSig>(); u::<(InlineAddr, LimbSig)>();
        u::<Number>(); u::<PlainNumber>(); u::<usize>(); u::<u64>(); u::<[u8; 20]>(); u::<Limbs<u64>>();
        u::<Tail<AddrSetRaw>>(); u::<MyVec<Elem32>>(); u::<OptWrap<SmallOrLarge>>();
        let mut s = Sizer { config: [0; 2], writer: SizeWriter { bytes_written: 0 } };
        let _ = black_box(varint_u64_ordered(&mut s.writer, black_box(Endian::Big), 7));
    }
}

fn main() {
    for p in [
        entry::three_chunks as *const (), entry::deque_peek as *const (),
        entry::set_record as *const (), entry::state_record as *const (),
        entry::neg_three_chunks_fwd as *const (), entry::neg_deque_plain as *const (),
        entry::neg_set_plain_num as *const (), entry::neg_state_flat as *const (),
    ] { black_box(p); }
    uses::all();
}
