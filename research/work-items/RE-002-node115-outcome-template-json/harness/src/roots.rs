//! Shared by the two binaries: serde_json `PrettyFormatter` writers over `&mut Vec<u8>` (MIT). The crate has only value
//! types and roots: every writer is published generic code.
pub use serde::ser::{Serialize, SerializeMap, SerializeSeq, SerializeStructVariant};
use serde_json::ser::{CompactFormatter, Compound, PrettyFormatter};
pub use std::collections::VecDeque;

#[path = "filler.rs"]
pub mod filler;
#[path = "records.rs"]
mod records;
#[path = "tags.rs"]
mod tags;
#[path = "more.rs"]
pub mod more;
#[path = "sides.rs"]
pub mod sides;
#[path = "templates.rs"]
pub mod templates;
pub use records::*;
pub use tags::*;

pub type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
pub type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>, CompactFormatter>;
pub type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
pub type C<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

/// Keep one address per generic instance: the writer stays a separate function whatever its callers do.
pub struct Keep(#[allow(dead_code)] pub *const ());
unsafe impl Sync for Keep {}
macro_rules! keep { ($($(#[$m:meta])* $n:ident = $e:expr;)*) => { $( $(#[$m])* #[used] static $n: Keep = Keep($e as *const ()); )* } }
macro_rules! wide { ($($n:ident $k:literal;)*) => { $( keep! { $n = <Wide<$k> as Serialize>::serialize::<&'static mut Pretty<'static>>; } )* } }
