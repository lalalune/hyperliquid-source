//! Rows of the maps that this wave writes: stand-in keys and values with the layouts of the node.
use super::*;
macro_rules! outline { ($($n:ident $k:literal),*) => { $(
    /// Record whose writer is always a call.
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct $n(pub [u64; $k]);
    impl Serialize for $n {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut t = s.serialize_struct(stringify!($n), $k)?;
            for w in self.0.iter() { t.serialize_field("f", w)?; }
            t.end()
        }
    }
)* } }
outline!(ReadInput 5, ReadResult 6, FeeState 4, MarginTable 8);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct H20(pub [u8; 20]);
impl Serialize for H20 { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut text = [0; 2 + 2 * 20]; impl_serde::serialize::serialize_raw(&mut text, &self.0, s) } }
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct B20(pub H20);
#[derive(Ser)] pub struct Inner { pub x: u64, pub y: u64 }
/// Each map in a struct with a flattened part and in a plain one, as the state holds them.
#[derive(Ser)] pub struct Flat<A> { pub a: A, pub b: A, #[serde(flatten)] pub inner: Inner }
#[derive(Ser)] pub struct Plain<A> { pub a: A, pub b: A }
macro_rules! save { ($($t:ty;)*) => { $(
    #[cfg(feature = "flat")] all::<Flat<$t>>();
    #[cfg(feature = "plain")] all::<Plain<$t>>();
)* } }
pub fn run() {
    #[cfg(feature = "g1")] save! { L1Map<ReadInput, ReadResult>; exch::SeqMap<u64, FeeState>; L1Map<u32, MarginTable>; L1Map<B20, ()>; }
    #[cfg(feature = "g2")] save! { L1Map<User, book::BookUserState<book::PerpMarket>>; L1Map<User, book::BookUserState<book::SpotMarket>>; }
}
