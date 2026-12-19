//! Stand-in for the action-wire reason formatter of node 115 (0x46dd780): a bool field shown as one of two phrases.
//! The type name `Cause` and the two callers are ours; the callers only instantiate `<&Cause as Display>::fmt`.
use std::fmt;
use std::hint::black_box;
pub struct Cause(pub bool);
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 { f.write_str("during extreme L1 congestion") } else { f.write_str("immediately after network upgrade") }
    }
}
#[inline(never)]
pub fn post_only(c: &Cause) -> String { format!("Only post-only orders allowed {}", c) }
#[inline(never)]
pub fn withdrawals(c: &Cause) -> String { format!("Withdrawals disabled {}", c) }
fn main() {
    let c = Cause(std::env::args().count() > 3);
    black_box(post_only(&c)); black_box(withdrawals(&c));
}
