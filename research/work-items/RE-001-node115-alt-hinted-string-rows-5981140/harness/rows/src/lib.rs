//! Row types of two state maps, and the functions that append a row. `RawVec::grow_one` is never inlined, so its instance
//! is taken from the first crate that uses it; the readers then call it through a slot, as in the node.
#![forbid(unsafe_code)]
use serde::Deserialize;

/// A value that is checked later. Adapted from RE-001-node115-foundation-unvalidated-integer-rows.
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvalidated<T>(pub T);
pub type Text = Unvalidated<String>;

macro_rules! append { ($($name:ident: $value:ty;)*) => { $(
    const _: () = assert!(size_of::<(Text, $value)>() == 32);
    pub fn $name(rows: &mut Vec<(Text, $value)>, row: (Text, $value)) { rows.push(row) }
)* } }
append! { narrow: Unvalidated<u32>; wide: Unvalidated<u64>; }
