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
pub mod c2 {
    use alloy_primitives::Address; use serde::{Serialize, Serializer};
    use std::hash::RandomState; use indexmap::IndexMap;
    pub fn is_default<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }
    pub struct Sq<K, V, H = RandomState>(pub IndexMap<K, V, H>);
    impl<K: Serialize, V: Serialize, H> Serialize for Sq<K, V, H> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { indexmap::map::serde_seq::serialize(&self.0, s) }
    }
    impl<K, V, H: Default> Default for Sq<K, V, H> { fn default() -> Self { Sq(IndexMap::with_hasher(H::default())) } }
    impl<K, V, H> Sq<K, V, H> { pub fn is_empty(&self) -> bool { self.0.is_empty() } }
    impl<K: Eq + std::hash::Hash, V: PartialEq, H: std::hash::BuildHasher> PartialEq for Sq<K, V, H> { fn eq(&self, o: &Self) -> bool { self.0 == o.0 } }
    #[derive(Serialize, Default, PartialEq, Clone, Copy)] pub struct Ntl(pub u64);
    #[derive(Serialize, Default, PartialEq, Clone, Copy)] pub struct Sz(pub u64);
    #[derive(Serialize, Default, PartialEq, Clone, Copy)] pub struct Szi(pub i64);
    #[derive(Serialize, PartialEq, Clone, Copy)] pub struct Px(pub std::num::NonZeroU64);
    #[derive(Serialize, PartialEq, Clone, Copy)] pub struct RawLeverage(pub std::num::NonZeroU32);
    #[derive(Serialize, PartialEq)] pub struct SideMap<T>(pub [T; 2]);
    #[derive(Serialize, PartialEq)] pub struct PerpData { pub n: SideMap<Ntl>, pub s: SideMap<Sz>, #[serde(rename = "P")] pub pos: Szi, pub p: Px, pub l: RawLeverage }
    #[derive(Serialize, Default, PartialEq)] pub struct UserData { #[serde(skip_serializing_if = "is_default")] pub e: Ntl, #[serde(skip_serializing_if = "Sq::is_empty")] pub a: Sq<u64, PerpData> }
    #[derive(Serialize, Default)] pub struct Extra { pub u: Option<UserData>, pub d: Option<PerpData> }
    #[derive(Serialize, Default)] pub struct OpenOrderTracker { pub user_to_data: Sq<Address, UserData> }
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
    {
        let mut se = rmp_serde::Serializer::new(Vec::new());
        serde::Serialize::serialize(&std::hint::black_box(c2::OpenOrderTracker::default()), &mut se).unwrap();
        n += se.into_inner().len();
    }
    n += rmp_serde::to_vec_named(&std::hint::black_box(c1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(c2::OpenOrderTracker::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(c2::Extra::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat0::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat1::S::default())).unwrap().len();
    n += rmp_serde::to_vec_named(&std::hint::black_box(flat2::S::default())).unwrap().len();
    n
}
