#![forbid(unsafe_code)]
//! Serializable order-book types (and the trailing-stop retracement) of `l1/src/book`, written from the node 115
//! wire names and layouts, and instantiated for the writers the node uses.

mod levels;
mod retracement;
mod slab;
mod wire;

fn main() {
    let n = std::env::args().count();
    wire::pin::<slab::Entry<slab::OrderA>>(n);
    wire::pin::<slab::Entry<slab::OrderB>>(n);
    wire::pin::<levels::Levels<levels::PriorityKey, levels::Level>>(n);
    wire::pin::<retracement::Retracement<retracement::Spot>>(n);
    wire::pin::<retracement::Retracement<retracement::Perp>>(n);
    wire::pin_others(n);
}
