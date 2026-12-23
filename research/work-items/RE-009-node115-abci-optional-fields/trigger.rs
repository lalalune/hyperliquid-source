#![forbid(unsafe_code)]
// RE-009 #3923. MIT probe adapted from RE-005-i3912-trigger-writers.
// Use the independently reconstructed quantity conversion from RE-004.
#[path = "l1/src/wire_qty.rs"]
mod wire_qty;

use rmp_serde::{
    encode::{Error, FallibleWriter},
    Serializer,
};
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
    #[inline(always)]
    fn from(trigger: Trigger) -> Self {
        let Trigger {
            is_market,
            trigger_px,
            tpsl,
        } = trigger;
        Self {
            is_market,
            trigger_px: wire_qty::wire_qty_to_string(trigger_px),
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

#[test]
fn named_and_compact() {
    for (n, text) in [
        (0, "0"),
        (1, "0.00000001"),
        (100_000_000, "1"),
        (123_400_000, "1.234"),
        (i64::MAX as u64, "92233720368.54775807"),
    ] {
        for (tpsl, tag) in [(Tpsl::Tp, b"tp"), (Tpsl::Sl, b"sl")] {
            for (is_market, marker) in [(false, 0xc2), (true, 0xc3)] {
                let v = Trigger {
                    is_market,
                    trigger_px: n,
                    tpsl,
                };
                let mut named = b"\x83\xa8isMarket".to_vec();
                named.push(marker);
                named.extend(b"\xa9triggerPx");
                let mut compact = vec![0x93, marker];
                for buf in [&mut named, &mut compact] {
                    buf.push(0xa0 + text.len() as u8);
                    buf.extend(text.as_bytes());
                }
                named.extend(b"\xa4tpsl");
                for buf in [&mut named, &mut compact] {
                    buf.push(0xa2);
                    buf.extend(tag);
                }
                assert_eq!(rmp_serde::to_vec(&v).unwrap(), compact);
                assert_eq!(rmp_serde::to_vec_named(&v).unwrap(), named);
            }
        }
    }
}

#[test]
#[should_panic(expected = "TryFromIntError")]
fn quantity_outside_signed_range() {
    let _ = wire_qty::wire_qty_to_string(1u64 << 63);
}
