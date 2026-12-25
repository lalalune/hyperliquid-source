//! RE-005 #3912. Keep the generic tagged entry observable across a call boundary.
//! This one-field fixture only instantiates the helper. The tests below exercise
//! the independently reconstructed six-field payload from the action crate.
#![forbid(unsafe_code)]
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[derive(Serialize)]
#[serde(tag = "type")]
#[allow(dead_code)]
enum Fixture {
    #[serde(rename = "sample")]
    Item(Pinned),
}

struct Sample {
    text: String,
}
impl Serialize for Sample {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut state = s.serialize_struct("Sample", 1)?;
        state.serialize_field("text", &self.text)?;
        state.end()
    }
}
struct Pinned(Sample);
impl Serialize for Pinned {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        black_box(Sample::serialize::<S> as fn(&Sample, S) -> _);
        black_box(
            S::serialize_struct
                as fn(S, &'static str, usize) -> Result<S::SerializeStruct, S::Error>,
        );
        self.0.serialize(s)
    }
}

fn main() {
    black_box(serde_json::to_vec_pretty::<Fixture> as fn(&_) -> _);
    black_box(serde_json::to_vec_pretty::<Displayed> as fn(&_) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut _, _));
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Displayed(u64);
impl Serialize for Displayed {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_alt_trading_action_serialize::{
        payloads::TrailingStopOrderAction,
        types::{Asset, RetracementWire, Text},
        Action,
    };
    use std::fmt::Write;

    fn quoted(s: &str) -> String {
        let mut out = String::from("\"");
        for ch in s.chars() {
            match ch {
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                ch if ch < ' ' => write!(out, "\\u{:04x}", ch as u32).unwrap(),
                ch => out.push(ch),
            }
        }
        out.push('"');
        out
    }

    #[test]
    fn sample_entry() {
        let sample = Fixture::Item(Pinned(Sample { text: "\n".into() }));
        assert_eq!(
            serde_json::to_vec_pretty(&sample).unwrap(),
            b"{\n  \"type\": \"sample\",\n  \"text\": \"\\n\"\n}"
        );
    }

    #[test]
    fn full_trailing_action() {
        let mut cases = 0;
        let ascii: String = (0u8..=127).map(char::from).collect();
        let mut all = ascii;
        all.push_str("é水🚲");
        for text in ["", "0.002", &all] {
            let escaped = quoted(text);
            for (name, ctor) in [
                ("pct", RetracementWire::Pct as fn(Text) -> RetracementWire),
                ("px", RetracementWire::Px),
            ] {
                for asset in [0, 9, 10, 99, 100, 9999, 10000, 100_000_000, u32::MAX] {
                    let side = asset % 2 == 1;
                    for enabled in [false, true] {
                        let price = if enabled { &escaped[..] } else { "null" };
                        let action = Action::TrailingStopOrder(TrailingStopOrderAction {
                            asset: Asset(asset),
                            is_buy: side,
                            sz: Text(text.to_owned()),
                            reduce_only: enabled,
                            retracement: ctor(Text(text.to_owned())),
                            activation_px: enabled.then(|| Text(text.to_owned())),
                        });
                        for pad in ["", "  ", "\t"] {
                            let expected = format!(
                                r#"{{
{pad}"type": "trailingStop",
{pad}"asset": {asset},
{pad}"isBuy": {side},
{pad}"sz": {escaped},
{pad}"reduceOnly": {enabled},
{pad}"retracement": {{
{pad}{pad}"{name}": {escaped}
{pad}}},
{pad}"activationPx": {price}
}}"#
                            );
                            for cap in [
                                0,
                                1,
                                8,
                                16,
                                expected.len() - 1,
                                expected.len(),
                                expected.len() + 1,
                            ] {
                                let mut out = Vec::with_capacity(cap);
                                let formatter =
                                    serde_json::ser::PrettyFormatter::with_indent(pad.as_bytes());
                                let mut ser =
                                    serde_json::Serializer::with_formatter(&mut out, formatter);
                                action.serialize(&mut ser).unwrap();
                                assert_eq!(out, expected.as_bytes());
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 2268);
        println!("full trailingStop outputs {cases}");
    }
}
