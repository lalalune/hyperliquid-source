//! Retain actual derived readers; their Visitor::expecting implementations are compared.
use node115_alt_trading_action_deserialize::payloads::{
    schedule_cancel::ScheduleCancelAction, twap_cancel::TwapCancelAction,
    twap_order::TwapOrderAction, usd_class_transfer::UsdClassTransferAction,
    system_usd_class_transfer::SystemUsdClassTransferAction,
};
use serde::{__private229::de::{Content, ContentDeserializer}, Deserialize};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Negative control: identical field shape and description length, different name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct TwapOtherAction {
    twap: node115_alt_trading_action_deserialize::types::Twap,
    details: Option<node115_alt_trading_action_deserialize::types::TwapDetailsWire>,
}

fn decode<'de, T: Deserialize<'de>>(input: Content<'de>) -> Result<T, rmp_serde::decode::Error> {
    T::deserialize(ContentDeserializer::new(input))
}

fn main() {
    std::hint::black_box(decode::<ScheduleCancelAction> as fn(_) -> _);
    std::hint::black_box(decode::<TwapCancelAction> as fn(_) -> _);
    std::hint::black_box(decode::<TwapOrderAction> as fn(_) -> _);
    std::hint::black_box(decode::<UsdClassTransferAction> as fn(_) -> _);
    std::hint::black_box(decode::<SystemUsdClassTransferAction> as fn(_) -> _);
    std::hint::black_box(decode::<TwapOtherAction> as fn(_) -> _);
}
