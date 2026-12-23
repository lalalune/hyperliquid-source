pub mod c0 {
    use alloy_primitives::{Address, B128}; use serde::{Serialize, Serializer};
    use std::hash::{BuildHasherDefault, DefaultHasher, RandomState};
    use indexmap::IndexMap;
    #[derive(Serialize, Default, PartialEq, Eq, Hash, Clone, Copy)] #[serde(transparent)] #[repr(C, align(16))] pub struct Cl(pub B128);
    pub struct Sq<K, V, H>(pub IndexMap<K, V, H>);
    impl<K: Serialize, V: Serialize, H> Serialize for Sq<K, V, H> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { indexmap::map::serde_seq::serialize(&self.0, s) }
    }
    impl<K, V, H: Default> Default for Sq<K, V, H> { fn default() -> Self { Sq(IndexMap::with_hasher(H::default())) } }
    pub type Z = BuildHasherDefault<DefaultHasher>;
    #[derive(Serialize, Default)] pub struct Tr { pub o: Sq<u64, Cl, Z>, pub c: Sq<Cl, u64, RandomState> }
    #[derive(Serialize, Default)] pub struct S { pub user_trackers: Sq<Address, Tr, RandomState> }
}
pub mod c1 {
    use alloy_primitives::Address; use base::*; use serde::Serialize;
    #[derive(Serialize, Default)] pub struct S { pub a: IxSeq<Address, Address>, pub b: IxSeq<Address, u64>, pub c: IxSeq<u64, Address> }
}
pub mod flat0 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y0_s11: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat1 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y1_s11: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
pub mod flat2 {
    use serde::Serialize;
    #[derive(Serialize, Default)] pub struct In { pub y2_s11: u64 }
    #[derive(Serialize, Default)] pub struct S { pub a: u64, #[serde(flatten)] pub i: In }
}
#[inline(never)] pub fn run() -> usize {
    let mut n = 0;
    let mut w: Vec<u64> = std::hint::black_box(Vec::new()); w.reserve(std::hint::black_box(3)); n += w.capacity();
    let mut z: Vec<[u64; 3]> = std::hint::black_box(Vec::new()); z.reserve(std::hint::black_box(5)); n += z.capacity();
    n += rmp_serde::to_vec_named(&std::hint::black_box(c0::S::default())).unwrap().len();
    {
        let mut se = rmp_serde::Serializer::new(Vec::new());
        serde::Serialize::serialize(&std::hint::black_box(c0::S::default()), &mut se).unwrap();
        n += se.into_inner().len();
    }
    n += rmp_serde::to_vec_named(&std::hint::black_box(c1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
