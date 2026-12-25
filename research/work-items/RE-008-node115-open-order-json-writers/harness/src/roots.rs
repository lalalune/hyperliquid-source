#![allow(dead_code, unused_imports, unused_macros)]
//! serde_json `PrettyFormatter` writers of the node's state records (MIT).
//! `W<N>` and `D<N>` stand for a payload whose writer is a separate function: only size and alignment are meant.
pub use serde::ser::{Serialize, SerializeMap, SerializeSeq, SerializeStruct, Serializer};
pub use serde_json::ser::{Compound, CompactFormatter, PrettyFormatter};
pub use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
pub use std::net::Ipv4Addr;
pub use std::hint::black_box;

#[path = "hex.rs"]
mod hex;
#[path = "types.rs"]
mod types;
#[path = "small.rs"]
mod small;
#[path = "order.rs"]
pub mod order;
#[global_allocator]
static GA: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub use small::*;
pub use hex::*;
pub use types::*;

pub type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
pub type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>, CompactFormatter>;
pub type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
pub type C<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

/// Keep one address per generic instance: the writer stays a separate function whatever its callers do.
pub struct Keep(#[allow(dead_code)] pub *const ());
unsafe impl Sync for Keep {}
macro_rules! keep { ($($n:ident = $e:expr;)*) => { $( #[used] pub static $n: Keep = Keep($e as *const ()); )* } }
macro_rules! entry { ($($n:ident $c:ident $t:ty;)*) => { $( keep! {
    $n = <P<'static> as SerializeMap>::serialize_entry::<str, $t>;
    $c = <C<'static> as SerializeMap>::serialize_entry::<str, $t>;
} )* } }
macro_rules! element { ($($n:ident $c:ident $t:ty;)*) => { $( keep! {
    $n = <P<'static> as SerializeSeq>::serialize_element::<$t>;
    $c = <C<'static> as SerializeSeq>::serialize_element::<$t>;
} )* } }
macro_rules! whole { ($($n:ident $c:ident $t:ty;)*) => { $( keep! {
    $n = <$t as Serialize>::serialize::<&'static mut Pretty<'static>>;
    $c = <$t as Serialize>::serialize::<&'static mut Compact<'static>>;
} )* } }
/// Writers whose only address is their call: the optimizer may change their signature.
#[inline(never)]
pub fn whole_value(v: &serde_json::Value, s: &mut Pretty<'_>) { black_box(v.serialize(s)).ok(); }
#[inline(never)]
pub fn whole_value_c(v: &serde_json::Value, s: &mut Compact<'_>) { black_box(v.serialize(s)).ok(); }
pub(crate) use {element, entry, keep, whole};
