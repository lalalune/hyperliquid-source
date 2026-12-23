//! Stand-ins for field values. Only the size, the way the value is written and the number of its users matter; K keeps two
//! types of one size apart.
use serde::ser::{Serialize, Serializer};

/// The writer of the value is a separate function with the value first.
pub struct Far<const N: usize, const K: u32>(pub [u64; N]);
impl<const N: usize, const K: u32> Serialize for Far<N, K> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { (K, self.0.as_slice()).serialize(s) }
}
/// The value is written by a separate function of the serializer (as `collect_seq` is).
pub struct Seq<const N: usize, const K: u32>(pub [u64; N]);
#[inline(never)]
fn sequence<S: Serializer, const N: usize, const K: u32>(s: S, v: &Seq<N, K>) -> Result<S::Ok, S::Error> { (K, v.0.as_slice()).serialize(s) }
impl<const N: usize, const K: u32> Serialize for Seq<N, K> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { sequence(s, self) }
}
/// A list that is written inside the writer of its field.
pub struct List<const N: usize, const K: u32>(pub [u64; N]);
impl<const N: usize, const K: u32> Serialize for List<N, K> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.0.iter().map(|x| x ^ K as u64)) }
}

/// A record in the memory order of the node with a writer in its serialization order, in the form that `derive(Serialize)` has.
#[macro_export]
macro_rules! record {
    ($(#[$m:meta])* $n:ident { $($at:ident: $t:ty,)* } writes $($k:ident)*) => {
        $(#[$m])*
        #[repr(C)]
        pub struct $n { $(pub $at: $t),* }
        impl serde::Serialize for $n {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut q = match serde::Serializer::serialize_struct(s, stringify!($n), [$(stringify!($k)),*].len()) { Ok(v) => v, Err(e) => return Err(e) };
                $( match serde::ser::SerializeStruct::serialize_field(&mut q, stringify!($k), &self.$k) { Ok(v) => v, Err(e) => return Err(e) }; )*
                serde::ser::SerializeStruct::end(q)
            }
        }
    };
}
