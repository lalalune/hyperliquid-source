//! Filler code that steers how rustc splits this crate into codegen units. It models nothing of the node.
use std::hint::black_box;
use tokio::sync::broadcast::Receiver;

pub struct Mark;
trait Weight {
    fn weigh();
}
macro_rules! filler {
    () => { let mut x = black_box(1u64); filler!(@ x a a a a a a a a); black_box(x); };
    (@ $x:ident $($a:ident)*) => { $( filler!(@@ $x $a a a a a a a a a a a a a a a a); )* };
    (@@ $x:ident $b:ident $($a:ident)*) => { $( filler!(@@@ $x $a); )* };
    (@@@ $x:ident $a:ident) => {
        $x = black_box($x ^ 1); $x = black_box($x ^ 2); $x = black_box($x ^ 3); $x = black_box($x ^ 4);
        $x = black_box($x ^ 5); $x = black_box($x ^ 6); $x = black_box($x ^ 7); $x = black_box($x ^ 8);
    };
}
impl Weight for Receiver<Mark> {
    #[inline(never)]
    fn weigh() {
        filler!();
        filler!();
    }
}
#[inline(never)]
pub fn users() {
    black_box(<Receiver<Mark> as Weight>::weigh as fn());
}
