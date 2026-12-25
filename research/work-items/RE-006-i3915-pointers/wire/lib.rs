#![forbid(unsafe_code)]
#[path = "../common.rs"]
mod query;
use serde::{
    de::value::{self, Error},
    Deserialize,
};
use wire::{
    payloads::*,
    types::{ModifyWire, OrderTypeWire, RetracementWire},
};

pub fn order_type() -> &'static [&'static str] {
    query::schema::<OrderTypeWire>()
}
pub fn retracement() -> &'static [&'static str] {
    query::schema::<RetracementWire>()
}
pub fn cancel() -> &'static [&'static str] {
    query::schema::<CancelAction>()
}
pub fn cancel_by_cloid() -> &'static [&'static str] {
    query::schema::<CancelByCloidAction>()
}
pub fn modify() -> &'static [&'static str] {
    query::schema::<ModifyAction>()
}
pub fn batch_modify() -> &'static [&'static str] {
    query::schema::<BatchModifyAction>()
}
pub fn twap_order() -> &'static [&'static str] {
    query::schema::<TwapOrderAction>()
}
pub fn twap_cancel() -> &'static [&'static str] {
    query::schema::<TwapCancelAction>()
}
pub fn order() -> &'static [&'static str] {
    query::schema::<OrderAction>()
}
pub fn modify_wire() -> Error {
    query::empty_sequence::<ModifyWire>()
}
pub fn cancel_field(key: u64) -> Option<Error> {
    numeric_key::<CancelAction>(key)
}
pub fn order_field(key: u64) -> Option<Error> {
    numeric_key::<OrderAction>(key)
}

fn numeric_key<T: Deserialize<'static>>(index: u64) -> Option<value::Error> {
    T::deserialize(value::MapDeserializer::new(std::iter::once((index, ())))).err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_fields() {
        assert_eq!(cancel(), cancel_by_cloid());
        assert_eq!(twap_cancel(), ["a", "asset", "t", "twapId"]);
        let empty = modify_wire().to_string();
        assert!(empty.ends_with("struct ModifyWire with 2 elements"));
        println!(
            "Cancel / CancelByCloid {:?}, TwapCancel {:?}, ModifyWire empty sequence -> {empty}",
            cancel(),
            twap_cancel()
        );
    }
    #[test]
    fn field_boundaries() {
        for (count, field) in [
            (2, cancel_field as fn(u64) -> Option<Error>),
            (3, order_field),
        ] {
            for index in [0, count - 1, count, u64::MAX] {
                let diagnostic = field(index)
                    .map(|error| error.to_string())
                    .unwrap_or_default();
                let outside = diagnostic.contains(&format!("field index 0 <= i < {count}"));
                println!("field {index} of {count} out of bounds = {outside}");
                assert_eq!(outside, index >= count);
            }
        }
    }
}
