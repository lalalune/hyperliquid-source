#![forbid(unsafe_code)]
//! Serializable order-book types of `l1/src/book`, written from the node 115
//! wire names and layouts, and instantiated for the writers the node uses.

mod levels;
mod slab;
mod wire;

fn main() {
    let n = std::env::args().count();
    wire::pin::<slab::Entry<slab::OrderA>>(n);
    wire::pin::<slab::Entry<slab::OrderB>>(n);
    wire::pin::<levels::Levels<levels::PriorityKey, levels::Level>>(n);
    wire::pin::<levels::OrderBookBase>(n);
    wire::pin::<levels::OrderBookWithAsset>(n);
    wire::pin_others(n);
}
