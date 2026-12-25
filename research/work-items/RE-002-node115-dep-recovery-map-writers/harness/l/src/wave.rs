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
/// Records of words with derived writers: they stay functions of their own, while the byte-sequence probe of rmp-serde is inlined.
#[cfg(feature = "g3")] pub mod derived {
    use super::*;
    macro_rules! words { ($($n:ident { $($f:ident)* })*) => { $( #[derive(Ser, Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct $n { $(pub $f: u64),* } )* } }
    words! {
        ReadInput { address input gas caller block } ReadResult { gas_used bytes status logs refund kind } FeeState { fee_scale share_a share_b updated }
        Delayed { a b c d e f g h i j k l m n } Signed { a b c d e f g h i }
    }
}
pub fn run() {
    #[cfg(feature = "g1")] save! { L1Map<ReadInput, ReadResult>; exch::SeqMap<u64, FeeState>; L1Map<u32, MarginTable>; L1Map<B20, ()>; }
    #[cfg(feature = "g2")] save! { L1Map<User, book::BookUserState<book::PerpMarket>>; L1Map<User, book::BookUserState<book::SpotMarket>>; }
    #[cfg(feature = "g3")] save! {
        L1Map<derived::ReadInput, derived::ReadResult>; exch::SeqMap<u64, derived::FeeState>; L1Map<u32, MarginTable>; L1Map<B20, ()>;
        L1Map<Token, UsdcPx>; L1Map<User, usize>; L1Map<User, (usize, spot::UtaKind)>; L1Map<Time, Vec<derived::Delayed>>;
        L1Map<u64, Vec<(Time, derived::Signed)>>; L1Map<u64, std::collections::BTreeSet<CSigner>>; L1Map<u64, std::collections::BTreeSet<B20>>;
    }
}
