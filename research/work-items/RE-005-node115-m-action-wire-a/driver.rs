use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    #[serde(rename(serialize = "trailingStop"))]
    TrailingStopOrder(TrailingStopOrderAction),
    Extra(Extra),
}
fn main() {
    type Compound<'a> =
        serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    black_box(<Compound as serde::ser::SerializeStruct>::end as fn(_) -> _);
    black_box(
        variant::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
            as fn(_, _, _) -> _,
    );
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
pub struct Extra {
    count: usize,
    name: &'static str,
    values: Vec<(&'static str, u64)>,
}
impl Serialize for Extra {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut map = s.serialize_struct(self.name, self.count)?;
        for (key, value) in &self.values {
            map.serialize_field(key, value)?;
        }
        map.end()
    }
}
#[repr(C)]
pub struct TrailingStopOrderAction {
    retracement: Retracement,
    sz: String,
    activation_px: Option<String>,
    asset: u32,
    is_buy: u8,
    reduce_only: u8,
}
#[repr(u8)]
pub enum Retracement {
    Pct(String),
    Px(String),
}
mod px {
    use super::*;
    #[inline(never)]
    pub fn variant<S: Serializer>(s: S, key: &'static str, val: &str) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_variant("RetracementWire", 1, key, val)
    }
}
use px::variant;
impl Serialize for Retracement {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Pct(text) => s.serialize_newtype_variant("RetracementWire", 0, "pct", text),
            Self::Px(text) => variant(s, "px", text),
        }
    }
}
impl Serialize for TrailingStopOrderAction {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut m = s.serialize_struct("TrailingStopOrderAction", 6)?;
        m.serialize_field("asset", &{ self.asset })?;
        m.serialize_field("isBuy", &(self.is_buy & 1 != 0))?;
        m.serialize_field("sz", &self.sz)?;
        m.serialize_field("reduceOnly", &(self.reduce_only & 1 != 0))?;
        m.serialize_field("retracement", &self.retracement)?;
        m.serialize_field("activationPx", &self.activation_px)?;
        m.end()
    }
}

#[test]
fn tagged_wire() {
    use std::mem::offset_of;
    type Order = TrailingStopOrderAction;
    assert_eq!(
        [
            offset_of!(Order, sz),
            offset_of!(Order, activation_px),
            offset_of!(Order, asset),
            offset_of!(Order, is_buy),
            offset_of!(Order, reduce_only)
        ],
        [0x20, 0x38, 0x50, 0x54, 0x55]
    );
    for (kind, retracement) in [
        ("pct", Retracement::Pct("a\nb".into())),
        ("px", Retracement::Px("a\nb".into())),
    ] {
        let mut order = Order {
            retracement,
            sz: "3".into(),
            activation_px: None,
            asset: u32::MAX,
            is_buy: 1,
            reduce_only: 0,
        };
        for price in [None, Some(""), Some("1\"2")] {
            order.activation_px = price.map(str::to_string);
            let action = Action::TrailingStopOrder(order);
            let tail = match price {
                None => "null",
                Some("") => "\"\"",
                _ => r#""1\"2""#,
            };
            let expected = format!(
                r#"{{
  "type": "trailingStop",
  "asset": 4294967295,
  "isBuy": true,
  "sz": "3",
  "reduceOnly": false,
  "retracement": {{
    "{kind}": "a\nb"
  }},
  "activationPx": {tail}
}}"#
            );
            for capacity in 0..=expected.len() {
                let mut buf = Vec::with_capacity(capacity);
                action
                    .serialize(&mut serde_json::Serializer::pretty(&mut buf))
                    .unwrap();
                assert_eq!(buf, expected.as_bytes());
            }
            let Action::TrailingStopOrder(value) = action else {
                unreachable!()
            };
            order = value;
        }
    }
}
