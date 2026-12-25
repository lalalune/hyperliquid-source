//! The window totals, in a module (codegen unit) of its own: the call is inlined at link time, not before.
use crate::observer::Observer;
pub fn tally(o: &mut Observer, count: u64, product: f64) { o.window.totals.add(count, product); }
