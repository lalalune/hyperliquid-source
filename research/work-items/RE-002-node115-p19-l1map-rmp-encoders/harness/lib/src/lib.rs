//! Independently authored stand-ins for the node 115 L1Map encoders.
use serde::ser::{SerializeStruct, Serializer};
use serde::Serialize;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum L1Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(i) => i.next().map(|(k, v)| (k, v)), Self::Large(i) => i.next() }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(i) => i.size_hint(), Self::Large(i) => i.size_hint() }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self { Self::Small(d) => L1Iter::Small(d.iter()), Self::Large(m) => L1Iter::Large(m.iter()) };
        s.collect_seq(it)
    }
}
static DIG: &[u8; 16] = b"0123456789abcdef";
#[no_mangle]
#[inline(never)]
pub fn p19_to_hex_raw<'a>(b: &'a mut [u8], a: &[u8], skip: bool) -> &'a str {
    if skip { return ""; }
    b[0] = 48;
    b[1] = 120;
    for (i, x) in a.iter().enumerate() {
        b[2 + 2 * i] = DIG[(x >> 4) as usize];
        b[3 + 2 * i] = DIG[(x & 15) as usize];
    }
    std::str::from_utf8(b).unwrap()
}
macro_rules! addr { ($($n:ident)*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; 20]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut b = [0u8; 42];
            s.serialize_str(p19_to_hex_raw(&mut b, &self.0, false))
        }
    }
)* } }
addr!(Addr AddrB AddrC AddrD);
macro_rules! num { ($($n:ident $t:ty),*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    pub struct $n(pub $t);
)* } }
num!(NA u64, NB u64, NC u64, ND u64, MA u32, MB u32, IA i64);
macro_rules! rec { ($($name:ident $n:literal),*) => { $(
    pub struct $name(pub [u64; $n]);
    impl Serialize for $name {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut st = s.serialize_struct(stringify!($name), $n)?;
            for w in self.0.iter() { st.serialize_field("f", w)?; }
            st.end()
        }
    }
)* } }
rec!(R2 2, R3 3, R4 4, R5 5, R6 6, R7 7, R8 8, R9 9, R10 10, R12 12, R16 16, R24 24);
#[derive(Serialize)]
pub struct Inner { pub x: u64, pub y: u64 }
#[derive(Serialize)]
pub struct Flat2<A> { pub a: A, pub b: A, #[serde(flatten)] pub inner: Inner }
#[derive(Serialize)]
pub struct Plain2<A> { pub a: A, pub b: A }
#[inline(never)]
pub fn ser_all<T: Serialize>(v: &T) {
    let _ = std::hint::black_box(rmp_serde::to_vec(v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));
}
#[macro_export]
macro_rules! go { ($(($K:ty, $V:ty))*) => { $(
    ser_all(&std::hint::black_box(Flat2::<L1Map<$K, $V>> { a: L1Map::Small(Default::default()), b: L1Map::Large(Default::default()), inner: Inner { x: 1, y: 2 } }));
)* } }
#[macro_export]
macro_rules! gop { ($(($K:ty, $V:ty))*) => { $(
    ser_all(&std::hint::black_box(Plain2::<L1Map<$K, $V>> { a: L1Map::Small(Default::default()), b: L1Map::Large(Default::default()) }));
)* } }

/// Text types: the number is formatted out of line from a reference, so the element writer takes a pointer.
macro_rules! txt { ($($n:ident $t:ty),*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub $t);
    impl $n {
        #[inline(never)]
        pub fn text<'a>(&self, b: &'a mut [u8; 32]) -> &'a str {
            std::hint::black_box((&self.0, &mut *b));
            std::str::from_utf8(&b[..7]).unwrap_or(stringify!($n))
        }
    }
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut b = [0u8; 32];
            s.serialize_str(self.text(&mut b))
        }
    }
)* } }
txt!(T4 u32, T4B u32, T8 u64, T8B u64, T8C u64, T12 [u32; 3], T12B [u32; 3], T16 [u64; 2], T16B [u64; 2], T24 [u64; 3], T24B [u64; 3], T32 [u64; 4], T32B [u64; 4], T72 [u64; 9], T72B [u64; 9]);
macro_rules! qrec { ($($name:ident $t:ty, $n:literal);*) => { $(
    pub struct $name(pub [$t; $n]);
    impl Serialize for $name {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut st = s.serialize_struct(stringify!($name), $n)?;
            for w in self.0.iter() { st.serialize_field("f", w)?; }
            st.end()
        }
    }
)* } }
qrec!(Q3 u32, 3; Q2 u32, 2; Q4 u32, 4; Q9 u32, 9; B21 u8, 21; R22 u64, 22; R20 u64, 20; R11 u64, 11; R27 u64, 27; R23 u64, 23);
#[derive(Serialize)]
pub struct FlatV<K, V> { pub a: Vec<(K, V)>, pub b: Vec<(K, V)>, #[serde(flatten)] pub inner: Inner }
#[derive(Serialize)]
pub struct PlainV<K, V> { pub a: Vec<(K, V)>, pub b: Vec<(K, V)> }
#[macro_export]
macro_rules! gv { ($(($K:ty, $V:ty))*) => { $(
    ser_all(&std::hint::black_box(FlatV::<$K, $V> { a: Vec::new(), b: Vec::new(), inner: Inner { x: 1, y: 2 } }));
)* } }
#[macro_export]
macro_rules! gvp { ($(($K:ty, $V:ty))*) => { $(
    ser_all(&std::hint::black_box(PlainV::<$K, $V> { a: Vec::new(), b: Vec::new() }));
)* } }

rec!(W2a 2, W2b 2, W2c 2, W2d 2, W3a 3, W3b 3, W3c 3, W3d 3, W4a 4, W4b 4, W4c 4, W4d 4, W5a 5, W5b 5, W5c 5, W5d 5, W6a 6, W6b 6, W6c 6, W6d 6, W8a 8, W8b 8, W8c 8, W8d 8, W9a 9, W9b 9, W9c 9, W9d 9, W11a 11, W11b 11, W11c 11, W11d 11, W12a 12, W12b 12, W12c 12, W12d 12, W13a 13, W13b 13, W13c 13, W13d 13, W16a 16, W16b 16, W16c 16, W16d 16, W20a 20, W20b 20, W20c 20, W20d 20, W22a 22, W22b 22, W22c 22, W22d 22, W23a 23, W23b 23, W23c 23, W23d 23, W27a 27, W27b 27, W27c 27, W27d 27);
qrec!(Q3a u32, 3; Q3b u32, 3; Q3c u32, 3; Q3d u32, 3; Q5a u32, 5; Q5b u32, 5; Q5c u32, 5; Q5d u32, 5; Q9a u32, 9; Q9b u32, 9; Q9c u32, 9; Q9d u32, 9; B21a u8, 21; B21b u8, 21; B21c u8, 21; B21d u8, 21; Q2a u32, 2; Q2b u32, 2; Q2c u32, 2; Q2d u32, 2; Q4a u32, 4; Q4b u32, 4; Q4c u32, 4; Q4d u32, 4; Q1a u32, 1; Q1b u32, 1; Q1c u32, 1; Q1d u32, 1; W1a u64, 1; W1b u64, 1; W1c u64, 1; W1d u64, 1);
txt!(T64 [u64; 8], T64B [u64; 8], T20 [u32; 5], T20B [u32; 5], T1 u8, T2 u16, U4 u32, U8 u64, T40 [u64; 5], T40B [u64; 5]);

macro_rules! hash { ($($n:ident)*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; 32]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut b = [0u8; 66];
            s.serialize_str(p19_to_hex_raw(&mut b, &self.0, false))
        }
    }
)* } }
hash!(Ha Hb Hc Hd He Hf);
macro_rules! hash64 { ($($n:ident)*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; 64]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut b = [0u8; 130];
            s.serialize_str(p19_to_hex_raw(&mut b, &self.0, false))
        }
    }
)* } }
hash64!(Sa Sb);

fn bs_zero(x: &u64) -> bool { *x == 0 }
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct Bs {
    #[serde(rename = "b", skip_serializing_if = "bs_zero")]
    pub buy: u64,
    #[serde(rename = "s", skip_serializing_if = "bs_zero")]
    pub sell: u64,
}
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct SideMap(pub [Bs; 2]);
rec!(W7a 7, W7b 7, W10a 10, W10b 10, W14a 14, W14b 14, W15a 15, W15b 15, W17a 17, W17b 17, W18a 18, W18b 18, W19a 19, W19b 19);
rec!(W4x 4, W26x 26, W33x 33);
qrec!(X26 u64, 26; X33 u64, 33; T48r u64, 6);
txt!(T48 [u64; 6], T48B [u64; 6]);
/// Trigger-like value: the second payload starts with a two-value dword, so the enum tag uses its niche.
#[derive(Serialize, Clone, Copy)]
#[repr(u32)]
pub enum Sel { A = 0, B = 1 }
#[derive(Serialize)]
#[repr(C)]
pub struct Tp<R> { pub sel: Sel, pub n: u32, pub rest: R }
#[derive(Serialize)]
pub enum St { #[serde(rename = "s")] S(X26), #[serde(rename = "t")] T(Tp<X26>) }
#[derive(Serialize)]
pub enum Vob { #[serde(rename = "vobs")] Vobs(X33), #[serde(rename = "obs")] Obs(Tp<X33>) }
#[derive(Serialize)]
pub enum Res { #[serde(rename = "success")] Success, #[serde(rename = "error")] Error(String) }
#[derive(Serialize, Clone, Copy)]
pub enum Mm { #[serde(rename = "normal")] Normal, #[serde(rename = "noCross")] NoCross, #[serde(rename = "strictIsolated")] StrictIsolated }
#[derive(Serialize, Clone, Copy)]
pub enum Ed { Enabled, Disabled }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kp { #[serde(rename = "usdtUsdcPx")] A, #[serde(rename = "nativePx")] B }
#[derive(Serialize)]
pub struct FlatL<T> { pub a: Vec<T>, pub b: Vec<T>, #[serde(flatten)] pub inner: Inner }
#[derive(Serialize)]
pub struct PlainL<T> { pub a: Vec<T>, pub b: Vec<T> }
#[macro_export]
macro_rules! gl { ($($T:ty)*) => { $(
    ser_all(&std::hint::black_box(FlatL::<$T> { a: Vec::new(), b: Vec::new(), inner: Inner { x: 1, y: 2 } }));
)* } }
#[macro_export]
macro_rules! glp { ($($T:ty)*) => { $(
    ser_all(&std::hint::black_box(PlainL::<$T> { a: Vec::new(), b: Vec::new() }));
)* } }

/// Vote-tracker values (layout of RE-008-node115-consensus-identity-batch-31): two maps, or a status and a map of them.
macro_rules! blob { ($($n:ident $k:literal),*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $n(pub [u8; $k]);
    impl Serialize for $n {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_bytes(&self.0) }
    }
)* } }
blob!(Y20 20, Y32 32, Y12 12, Z20 20);
#[derive(Serialize)]
pub enum QuorumStatus<V> { Q(V), N }
#[derive(Serialize)]
pub struct ValueState<A, B> { pub vks: L1Map<A, ()>, pub hvs: L1Map<B, ()> }
#[derive(Serialize)]
pub struct UniqueKeyState<V, A, B> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ValueState<A, B>> }
