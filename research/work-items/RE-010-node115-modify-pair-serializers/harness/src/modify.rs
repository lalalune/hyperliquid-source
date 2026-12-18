//! The order to change and its replacement.
use crate::ids::OrderId;
use node115_alt_trading_action_serialize::types::Order;
use serde::Serialize;

#[derive(Serialize)]
pub struct ModifyWire {
    pub oid: OrderId,
    pub order: Order,
}
