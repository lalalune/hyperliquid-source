// Is the local direct / external GOT partition a linker invariant?
// Only compile this experiment. The receipt lives in ELF symbols and RELAs.
#![allow(dead_code)]

#[cfg(hub)]
include!("node.inc");
#[cfg(not(hub))]
use hub::Node;

#[cfg(hub)]
#[inline(never)]
pub fn upper_three() -> Node {
    include!("body.inc")
}

#[cfg(not(hub))]
#[inline(never)]
fn lower_three() -> Node {
    include!("body.inc")
}

#[cfg(all(hub, mixed))]
#[inline(never)]
pub fn upper_user(n: usize) -> Node {
    std::hint::black_box(n);
    upper_three()
}

#[cfg(not(hub))]
#[inline(never)]
fn lower_user(n: usize) -> (Node, Node) {
    std::hint::black_box(n);
    (lower_three(), hub::upper_three())
}

#[cfg(not(hub))]
fn main() {
    #[cfg(not(private))]
    std::hint::black_box(lower_three as fn() -> Node);
    std::hint::black_box(lower_user(1));
    #[cfg(mixed)]
    std::hint::black_box(hub::upper_user(2));
}
