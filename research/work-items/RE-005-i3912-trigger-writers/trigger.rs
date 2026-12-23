use rmp_serde::{
    encode::{Error, FallibleWriter},
    Serializer,
};
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use node115_alt_trading_action_serialize::types::decimal;
#[derive(Clone, Copy)]
pub enum Tpsl {
    Tp,
    Sl,
}
impl Serialize for Tpsl {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Tp => s.serialize_unit_variant("Tpsl", 0, "tp"),
            Self::Sl => s.serialize_unit_variant("Tpsl", 1, "sl"),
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
fn main() {
    black_box(Trigger::serialize::<&mut Serializer<Vec<u8>>> as fn(_, _) -> Result<(), Error>);
    black_box(
        Trigger::serialize::<&mut Serializer<&mut FallibleWriter>> as fn(_, _) -> Result<(), Error>,
    );
    black_box(Tpsl::serialize::<&mut Serializer<Vec<u8>>> as fn(_, _) -> Result<(), Error>);
    black_box(Vec::<u64>::reserve as fn(_, usize));
}
