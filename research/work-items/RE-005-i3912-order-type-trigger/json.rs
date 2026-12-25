//! RE-005 #3912. Keep the borrowed compact and pretty JSON serializations
//! and a collect_str caller. The latter shares escaping of string contents.
#![forbid(unsafe_code)]
use node115_alt_trading_action_serialize::types::{Order, Tif, Tpsl, Trigger};
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub enum Kind {
    Limit { tif: Time },
    Trigger(Trigger),
}
impl Serialize for Kind {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;
        match self {
            Kind::Limit { tif } => {
                let mut v = s.serialize_struct_variant("OrderTypeWire", 0, "limit", 1)?;
                v.serialize_field("tif", tif)?;
                v.end()
            }
            Kind::Trigger(t) => s.serialize_newtype_variant("OrderTypeWire", 1, "trigger", t),
        }
    }
}
#[derive(Clone)]
pub struct Time(Tif);
impl Serialize for Time {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Tif::Alo => s.serialize_unit_variant("Tif", 0, "Alo"),
            Tif::Ioc => s.serialize_unit_variant("Tif", 1, "Ioc"),
            Tif::Gtc => s.serialize_unit_variant("Tif", 2, "Gtc"),
            Tif::FrontendMarket => s.serialize_unit_variant("Tif", 3, "FrontendMarket"),
            Tif::LiquidationMarket => s.serialize_unit_variant("Tif", 4, "LiquidationMarket"),
        }
    }
}
struct Display(u64);
impl Serialize for Display {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
fn main() {
    type Owned<'a> = &'a mut rmp_serde::Serializer<Vec<u8>>;
    type Compact<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
    type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    macro_rules! keep {
        ($s:ty) => {{
            black_box(Order::serialize::<$s> as fn(_, _) -> _);

            black_box(Trigger::serialize::<$s> as fn(_, _) -> _);
            black_box(Tif::serialize::<$s> as fn(_, _) -> _);
            black_box(Tpsl::serialize::<$s> as fn(_, _) -> _);
        }};
    }
    use serde::{ser::SerializeMap, Serializer};
    macro_rules! extra {
        ($s:ty) => {{
            black_box(Display::serialize::<$s> as fn(_, _) -> _);
            black_box(
                <<$s as Serializer>::SerializeMap as SerializeMap>::serialize_entry::<str, Kind>
                    as fn(_, _, _) -> _,
            );
            black_box(
                <<$s as Serializer>::SerializeMap as SerializeMap>::serialize_key::<str>
                    as fn(_, _) -> _,
            );
        }};
    }
    black_box(<Pretty as Serializer>::serialize_struct_variant as fn(_, _, _, _, _) -> _);
    extra!(Compact);
    extra!(Pretty);
    keep!(Owned);
    keep!(Compact);
    keep!(Pretty);
    black_box(Vec::<u64>::reserve as fn(_, usize));
}
