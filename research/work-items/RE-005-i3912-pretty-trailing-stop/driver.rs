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
#[repr(C)]
pub struct Retracement {
    px: bool,
    value: String,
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
        if self.px {
            variant(s, "px", &self.value)
        } else {
            s.serialize_newtype_variant("RetracementWire", 0, "pct", &self.value)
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
