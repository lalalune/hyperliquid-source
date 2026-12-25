use serde::{Deserialize, Serialize};
use std::hint::black_box;

#[derive(Serialize)]
struct Duration(f64);

impl<'de> Deserialize<'de> for Duration {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let value = f64::deserialize(de)?;
        if value.is_finite() && value >= 0.0 {
            Ok(Duration(value))
        } else {
            Err(serde::de::Error::custom("invalid Duration"))
        }
    }
}

#[derive(Deserialize, Serialize)]
enum Choice {
    Map(std::collections::BTreeMap<String, serde_json::Value>),
    Struct {
        name: String,
        secs: Duration,
        count: u64,
    },
    Pair(u32, Option<bool>),
    Empty,
}

fn exercise<S: serde::Serializer>(s: S, choice: u8) -> Result<S::Ok, S::Error> {
    use serde::ser::{SerializeMap, SerializeSeq, SerializeTupleVariant};
    match choice {
        0 => {
            let mut seq = black_box(s.serialize_seq(None)?);
            seq.serialize_element("hello")?;
            seq.end()
        }
        1 => {
            let mut map = black_box(s.serialize_map(None)?);
            map.serialize_key("key")?;
            black_box(&mut map).serialize_value(&123u64)?;
            map.end()
        }
        2 => {
            let mut pair = black_box(s.serialize_tuple_variant("Probe", 1, "Pair", 2)?);
            pair.serialize_field(&0u8)?;
            pair.serialize_field(&true)?;
            pair.end()
        }
        _ => s.collect_str(&std::net::Ipv4Addr::LOCALHOST),
    }
}

fn main() {
    black_box(raw_end as *const ());
    let text = black_box("");
    let mut de = serde_json::Deserializer::from_str(text);
    let _ = black_box(Duration::deserialize(&mut de));
    let _ = black_box(u64::deserialize(&mut de));
    let _ = black_box(<serde_json::Error as serde::de::Error>::custom(black_box(
        "invalid value",
    )));
    let x = serde_json::from_str::<Vec<Choice>>(text).unwrap();
    let _ = black_box(serde_json::to_vec(&x));
    let _ = black_box(serde_json::to_vec_pretty(&x));
    let _ = black_box(serde_json::to_value(&x));
    let _ = black_box(serde_json::from_str::<&serde_json::value::RawValue>(text));
    let _ = black_box(serde_json::from_slice::<&[u8]>(text.as_bytes()));
    let _ = black_box(
        serde_json::Deserializer::from_slice(text.as_bytes())
            .into_iter::<u64>()
            .next(),
    );
    let _ = black_box(
        serde_json::Deserializer::from_str(text)
            .into_iter::<u64>()
            .next(),
    );
    let mut ser = serde_json::Serializer::new(Vec::new());
    let _ = black_box(exercise(&mut ser, black_box(0)));
}

#[inline(never)]
fn raw_end(
    raw: <serde_json::value::Serializer as serde::Serializer>::SerializeStruct,
) -> serde_json::Result<serde_json::Value> {
    serde::ser::SerializeStruct::end(raw)
}
