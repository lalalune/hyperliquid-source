// RE-005 #3912. MIT, derived from RE-005-node115-m-action-wire-a/driver.rs
// and the Price adapter in RE-005-i3912-pretty-trailing-stop/driver.rs.
// Only the tagged payload serializer is compared. Extra keeps variable slice
// lengths in the tagged-struct entry. This is not the full Action enum.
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
        m.serialize_field("activationPx", &Price(&self.activation_px))?;
        m.end()
    }
}

// Reborrow the price inside each arm. For this profile the None check now
// precedes taking a writer reference in either branch.
struct Price<'a>(&'a Option<String>);
impl Serialize for Price<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Some(v) => v.serialize(s),
            None => s.serialize_none(),
        }
    }
}

#[test]
fn payload_layout() {
    use std::mem::{offset_of, size_of};
    type Order = TrailingStopOrderAction;
    assert_eq!(size_of::<Retracement>(), 0x20);
    assert_eq!(size_of::<Option<String>>(), 0x18);
    assert_eq!(size_of::<Order>(), 0x58);
    assert_eq!(
        [
            offset_of!(Order, retracement),
            offset_of!(Order, sz),
            offset_of!(Order, activation_px),
            offset_of!(Order, asset),
            offset_of!(Order, is_buy),
            offset_of!(Order, reduce_only)
        ],
        [0, 0x20, 0x38, 0x50, 0x54, 0x55]
    );
}

#[test]
fn tagged_wire() {
    let mut cases = 0;
    for (kind, ctor) in [
        ("pct", Retracement::Pct as fn(String) -> Retracement),
        ("px", Retracement::Px),
    ] {
        for (asset, side, reduce) in [(0, 0, 1), (9, 1, 1), (10, 0, 0), (u32::MAX, 1, 0)] {
            for (price, tail) in [
                (None, "null"),
                (Some(""), "\"\""),
                (Some("1\"2"), r#""1\"2""#),
            ] {
                let action = Action::TrailingStopOrder(TrailingStopOrderAction {
                    retracement: ctor("a\nb".into()),
                    sz: "3".into(),
                    activation_px: price.map(str::to_string),
                    asset,
                    is_buy: side,
                    reduce_only: reduce,
                });
                for indent in ["  ", "\t", ""] {
                    let expected = format!(
                        r#"{{
{indent}"type": "trailingStop",
{indent}"asset": {asset},
{indent}"isBuy": {},
{indent}"sz": "3",
{indent}"reduceOnly": {},
{indent}"retracement": {{
{indent}{indent}"{kind}": "a\nb"
{indent}}},
{indent}"activationPx": {tail}
}}"#,
                        side == 1,
                        reduce == 1
                    );
                    for capacity in 0..=expected.len() + 1 {
                        let mut buf = Vec::with_capacity(capacity);
                        let fmt = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
                        let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
                        action.serialize(&mut ser).unwrap();
                        assert_eq!(buf, expected.as_bytes());
                        cases += 1;
                    }
                }
            }
        }
    }
    println!("synthetic writer cases {cases}");
}
