//! Two argument formatters of the node 115 action-wire error Display. MIT.
//! The program is never run; the build only produces objects to compare.
use std::fmt;
pub struct S<'a>(pub &'a String);
pub struct U<'a>(pub &'a std::num::NonZeroU32);
impl fmt::Display for S<'_> { #[inline(never)] fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{}", *self.0) } }
impl fmt::Display for U<'_> { #[inline(never)] fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{}", *self.0) } }
fn main() { std::hint::black_box(keep as fn(_, _) -> _); }
#[no_mangle] pub fn keep(a: &String, b: &std::num::NonZeroU32) -> String { format!("{} {}", S(a), U(b)) }
