//! RE-005 #3912. Only the in-memory indented JSON path for evmRawTx.
#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only the slice pointer and length are observed. The extra word models
// possible interior mutability. Nothing reads it or depends on its value.
struct EvmBytes {
    bytes: Vec<u8>,
    _shared: std::sync::atomic::AtomicUsize,
}

struct EvmRawTxAction {
    data: Data,
}

impl Serialize for EvmRawTxAction {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("EvmRawTxAction", 1)?;
        st.serialize_field("data", &self.data)?;
        st.end()
    }
}

struct Data(EvmBytes);
impl Serialize for Data {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        text(&self.0.bytes, s)
    }
}

#[inline(never)]
fn text<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    // For the vector sink the string write cannot return an I/O error.
    // A control keeps the general fallible serializer interface.
    let result = s.serialize_str(&prefixed(bytes));
    #[cfg(control)]
    return result;
    #[cfg(not(control))]
    Ok(result.unwrap())
}

#[inline(never)]
fn prefixed(x: &[u8]) -> String {
    const_hex::encode_prefixed(x)
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
#[cfg_attr(not(test), allow(dead_code))] // The test build constructs this variant.
enum Action {
    EvmRawTx(Pinned),
}

// Keep both call boundaries available without changing either measured body.
struct Pinned(EvmRawTxAction);
impl Serialize for Pinned {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        black_box(
            EvmRawTxAction::serialize::<S> as fn(&EvmRawTxAction, S) -> Result<S::Ok, S::Error>,
        );
        black_box(
            S::serialize_struct
                as fn(S, &'static str, usize) -> Result<S::SerializeStruct, S::Error>,
        );
        self.0.serialize(s)
    }
}

fn encode(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}

// Keep the escape and vector growth helpers shared with other callers.
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self.0)
    }
}
fn display(v: &u64) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&Displayed(v))
}
fn grow(dest: &mut Vec<u64>, more: &[u64]) {
    dest.extend_from_slice(more)
}
fn main() {
    type Pretty<'a> =
        serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    black_box(text::<&mut Pretty<'_>> as fn(&[u8], _) -> _);
    black_box(display as fn(&_) -> _);
    black_box(grow as fn(&mut _, &_));
    black_box(encode as fn(&_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_alt_trading_action_serialize as alt;

    fn action(bytes: Vec<u8>) -> Action {
        Action::EvmRawTx(Pinned(EvmRawTxAction {
            data: Data(EvmBytes {
                bytes,
                _shared: 0.into(),
            }),
        }))
    }

    #[test]
    fn json_agrees_with_full_enum_and_independent_format() {
        use std::fmt::Write;
        for n in [
            0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257, 4096,
        ] {
            let bytes: Vec<_> = (0..n).map(|i| i as u8).collect();
            let mut expect = String::from("{\n  \"type\": \"evmRawTx\",\n  \"data\": \"0x");
            for b in &bytes {
                write!(expect, "{b:02x}").unwrap();
            }
            expect.push_str("\"\n}");
            let probe = action(bytes.clone());
            let full = alt::Action::EvmRawTx(alt::payloads::EvmRawTxAction {
                data: alt::unvalidated::Unvalidated(alt::bytes::EvmBytes { bytes, shared: 0 }),
            });
            assert_eq!(serde_json::to_vec_pretty(&full).unwrap(), expect.as_bytes());
            assert_eq!(encode(&probe).unwrap(), expect.as_bytes());
            for extra in [0, 1, 2, expect.len() - 1, expect.len()] {
                let mut buf = Vec::with_capacity(1 + extra);
                buf.push(b' ');
                serde_json::to_writer_pretty(&mut buf, &probe).unwrap();
                assert_eq!(buf[0], b' ');
                assert_eq!(&buf[1..], expect.as_bytes());
            }
        }
    }

    #[test]
    fn indentation_and_closing_delimiters() {
        for indent in ["", "  ", "\t"] {
            let mut out = Vec::new();
            let pretty = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
            let mut writer = serde_json::Serializer::with_formatter(&mut out, pretty);
            [action(vec![0, 0xaf]), action(vec![])]
                .serialize(&mut writer)
                .unwrap();
            let item = |v| {
                format!(
                    "{}{{\n{0}{0}\"type\": \"evmRawTx\",\n{0}{0}\"data\": \"0x{v}\"\n{0}}}",
                    indent
                )
            };
            assert_eq!(
                out,
                format!("[\n{},\n{}\n]", item("00af"), item("")).as_bytes()
            );
        }
    }
}
