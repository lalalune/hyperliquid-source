use node115_alt_trading_action_serialize::types::{Cloid, Order, OrderTypeWire};
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Update {
    Operation(Operations),
}
#[derive(Serialize)]
pub enum Operations {
    Order { orders: Vec<Order> },
    More { other: Order, shared: Extra },
}
#[derive(Serialize)]
pub struct Extra {
    asset_id: node115_alt_trading_action_serialize::vote_global::AssetWire,
    price: String,
    kind: OrderTypeWire,
    client: Option<Cloid>,
    order: Order,
}
fn main() {
    std::hint::black_box(serde_json::to_vec::<Update> as fn(&_) -> _);
    std::hint::black_box(rmp_serde::to_vec_named::<Update> as fn(&_) -> _);
}
