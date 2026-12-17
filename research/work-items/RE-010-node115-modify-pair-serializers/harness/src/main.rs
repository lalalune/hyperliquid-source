#![forbid(unsafe_code)]
//! MessagePack instances of the modify pair: an order id or client id, and the
//! order that replaces it. `Order` is the recovered action-wire type.
use node115_alt_trading_action_serialize::types::Order;

mod ids;
mod modify;
mod wire;

fn main() {
    let n = std::env::args().count();
    wire::pin::<modify::ModifyWire>(n);
    // Other users of the order and id writers, which keeps those out of line.
    wire::pin::<Order>(n);
    wire::pin::<ids::OrderId>(n);
    wire::pin::<ids::CancelByCloid>(n);
    wire::pin_others(n);
}
