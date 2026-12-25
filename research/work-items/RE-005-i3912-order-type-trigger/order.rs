//! RE-005 #3912. MIT. Only the Order.t path and its Trigger conversion.
//! The nested wrapper requests Serde's private buffered writers. Its name and
//! shape are compile-time inputs and are not proposed Action variants.
#![forbid(unsafe_code)]
#[cfg(buffered)]
use node115_alt_trading_action_serialize::types::Trigger;
use node115_alt_trading_action_serialize::types::{decimal, Cloid};
use node115_alt_trading_action_serialize::vote_global::AssetWire;
#[cfg(not(buffered))]
mod direct {
    // The two error-propagating arms are kept separate for MessagePack.
    // In the buffered build the crate's derived Tpsl instead yields unit
    // variant Content carrying the two original discriminants.
    use super::*;
    #[derive(Clone, Copy)]
    pub enum Tpsl {
        Tp,
        Sl,
    }
    impl Serialize for Tpsl {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Tp => Ok(s.serialize_unit_variant("Tpsl", 0, "tp")?),
                Self::Sl => Ok(s.serialize_unit_variant("Tpsl", 1, "sl")?),
            }
        }
    }
    #[derive(Clone, Serialize)]
    #[serde(into = "TriggerWireSerde")]
    pub struct Trigger {
        pub is_market: bool,
        pub trigger_px: u64,
        pub tpsl: Tpsl,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct TriggerWireSerde {
        pub is_market: bool,
        pub trigger_px: String,
        pub tpsl: Tpsl,
    }

    impl From<Trigger> for TriggerWireSerde {
        fn from(trigger: Trigger) -> Self {
            let Trigger {
                is_market,
                trigger_px,
                tpsl,
            } = trigger;
            Self {
                is_market,
                trigger_px: decimal(trigger_px),
                tpsl,
            }
        }
    }
}
#[cfg(not(buffered))]
use direct::Trigger;
use rmp_serde::{encode::Error, Serializer as MP};
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Serialize)]
#[serde(into = "OrderWireSerde")]
pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderTypeWire,
    pub cloid: Option<Cloid>,
}

#[derive(Serialize)]
pub struct OrderWireSerde {
    pub a: AssetWire,
    pub b: bool,
    pub p: String,
    pub s: String,
    pub r: bool,
    pub t: OrderTypeWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<Cloid>,
}

impl From<Order> for OrderWireSerde {
    fn from(order: Order) -> Self {
        let Order {
            asset,
            is_buy,
            limit_px,
            sz,
            reduce_only,
            order_type,
            cloid,
        } = order;
        Self {
            a: AssetWire(asset),
            b: is_buy,
            p: decimal(limit_px),
            s: decimal(sz),
            r: reduce_only,
            t: order_type,
            c: cloid,
        }
    }
}

#[derive(Clone)]
#[cfg_attr(not(buffered), derive(Serialize))]
#[cfg_attr(not(buffered), serde(rename_all = "camelCase"))]
pub enum OrderTypeWire {
    Limit { tif: Tif },
    Trigger(Trigger),
}

#[derive(Clone, Copy)]
#[cfg_attr(not(buffered), derive(Serialize))]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}
// Inline the conversion into Serde's generic field writer. Direct writers
// use the ordinary derive, since the target keeps them out of line.
#[cfg(buffered)]
impl Serialize for OrderTypeWire {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;
        match self {
            OrderTypeWire::Limit { tif } => {
                let mut v = s.serialize_struct_variant("OrderTypeWire", 0, "limit", 1)?;
                v.serialize_field("tif", tif)?;
                v.end()
            }
            OrderTypeWire::Trigger(t) => {
                s.serialize_newtype_variant("OrderTypeWire", 1, "trigger", t)
            }
        }
    }
}
#[derive(Serialize)]
pub enum Pair {
    Orders { orders: Vec<Order> },
}
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Nest {
    Batch(Pair),
}
fn main() {
    black_box(serde_json::to_vec::<Nest> as fn(_) -> _);
    black_box(rmp_serde::to_vec_named::<Nest> as fn(_) -> _);
    type S<'a> = &'a mut MP<&'a mut rmp_serde::encode::FallibleWriter>;
    black_box(<S as Serializer>::serialize_struct_variant as fn(_, _, _, _, _) -> _);
    black_box(<S as Serializer>::serialize_newtype_variant::<Trigger> as fn(_, _, _, _, _) -> _);
    black_box(OrderTypeWire::serialize::<S> as fn(_, _) -> Result<(), Error>);
    black_box(Order::serialize::<S> as fn(_, _) -> Result<(), Error>);
    black_box(Vec::<u64>::reserve as fn(_, usize));
    black_box(Tif::serialize::<S> as fn(_, _) -> Result<(), Error>);
    black_box(Trigger::serialize::<S> as fn(_, _) -> Result<(), Error>);
}

#[cfg(buffered)]
impl Serialize for Tif {
    #[cfg_attr(force_inline, inline(always))]
    #[cfg_attr(not(force_inline), inline)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Alo => s.serialize_unit_variant("Tif", 0, "Alo"),
            Self::Ioc => s.serialize_unit_variant("Tif", 1, "Ioc"),
            Self::Gtc => s.serialize_unit_variant("Tif", 2, "Gtc"),
            Self::FrontendMarket => s.serialize_unit_variant("Tif", 3, "FrontendMarket"),
            Self::LiquidationMarket => s.serialize_unit_variant("Tif", 4, "LiquidationMarket"),
        }
    }
}
