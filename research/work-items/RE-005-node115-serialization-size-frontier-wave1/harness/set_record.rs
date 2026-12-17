//! Node #115 size-counting set record encoder 0x542c500 (Record<usize, BTreeSet<[u8; 20]>>).
use size_model::*;
use std::hint::black_box;

pub mod keys {
    use super::*;
    #[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct Key(pub [u8; 20]);
    impl Encode for Key {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e)?; Ok(()) }
    }
    #[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct PlainKey(pub [u8; 20]);
    impl Encode for PlainKey {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e) }
    }
}
pub mod numbers {
    use super::*;
    #[repr(C)] pub struct Number(pub usize);
    impl Encode for Number { fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e)?; Ok(()) } }
    #[repr(C)] pub struct PlainNumber(pub usize);
    impl Encode for PlainNumber { fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e) } }
}
pub mod entry {
    use super::{keys::*, numbers::*, *};
    #[inline(never)] pub fn rec_key(x: &Record<Number, Set<Key>>, e: &mut Sizer) -> Res { x.encode(e) }
    #[inline(never)] pub fn neg_rec_plain_key(x: &Record<Number, Set<PlainKey>>, e: &mut Sizer) -> Res { x.encode(e) }
    #[inline(never)] pub fn neg_rec_plain_num(x: &Record<PlainNumber, Set<Key>>, e: &mut Sizer) -> Res { x.encode(e) }
}
pub mod uses {
    use super::{keys::*, numbers::*, *};
    fn u<T: Encode>() { black_box(<T as Encode>::encode::<Sizer> as fn(&T, &mut Sizer) -> Res); }
    #[inline(never)] pub fn all() { u::<Key>(); u::<PlainKey>(); u::<usize>(); u::<[u8; 20]>(); }
}
fn main() {
    for p in [entry::rec_key as *const (), entry::neg_rec_plain_key as *const (), entry::neg_rec_plain_num as *const ()] {
        black_box(p);
    }
    uses::all();
}
