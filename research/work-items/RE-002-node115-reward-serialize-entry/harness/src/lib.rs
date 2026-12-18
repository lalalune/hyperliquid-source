#![forbid(unsafe_code)]

use ruint::Uint;
use serde::ser::{Serialize, SerializeStruct, Serializer};

pub type U128 = Uint<128, 2>;
pub type Reward = Option<Vec<Vec<U128>>>;

pub struct Direct(pub Reward);
pub struct Referenced(pub Reward);

impl Serialize for Direct {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.is_none() {
            return serializer.serialize_struct("Direct", 0)?.end();
        }
        let mut state = serializer.serialize_struct("Direct", 1)?;
        let field = S::SerializeStruct::serialize_field::<Reward>;
        std::hint::black_box(field)(&mut state, "reward", &self.0)?;
        state.end()
    }
}

impl Serialize for Referenced {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.is_none() {
            return serializer.serialize_struct("Referenced", 0)?.end();
        }
        let mut state = serializer.serialize_struct("Referenced", 1)?;
        let field = S::SerializeStruct::serialize_field::<&Reward>;
        std::hint::black_box(field)(&mut state, "reward", &&self.0)?;
        state.end()
    }
}

// BoundedWriter is reproduced from jsonrpsee-core 0.26.1 (MIT),
// src/server/method_response.rs, to preserve its public writer semantics.
#[derive(Debug, Clone)]
struct BoundedWriter {
    max_len: usize,
    buf: Vec<u8>,
}

impl BoundedWriter {
    fn new(max_len: usize) -> Self {
        Self { max_len, buf: Vec::with_capacity(128) }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

impl std::io::Write for &mut BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let len = self.buf.len() + buf.len();
        if self.max_len >= len {
            self.buf.extend_from_slice(buf);
            Ok(buf.len())
        } else {
            Err(std::io::Error::new(std::io::ErrorKind::OutOfMemory, "Memory capacity exceeded"))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

type JsonCompound<'s, 'w> =
    serde_json::ser::Compound<'s, &'w mut BoundedWriter, serde_json::ser::CompactFormatter>;

#[inline(never)]
fn apply_direct<'s, 'w>(
    entry: fn(&mut JsonCompound<'s, 'w>, &str, &Reward) -> Result<(), serde_json::Error>,
    state: &mut JsonCompound<'s, 'w>,
    key: &str,
    value: &Reward,
) -> Result<(), serde_json::Error> {
    entry(state, key, value)
}

#[inline(never)]
fn apply_referenced<'s, 'w, 'r>(
    entry: fn(&mut JsonCompound<'s, 'w>, &str, &&'r Reward) -> Result<(), serde_json::Error>,
    state: &mut JsonCompound<'s, 'w>,
    key: &str,
    value: &&'r Reward,
) -> Result<(), serde_json::Error> {
    entry(state, key, value)
}

#[inline(never)]
pub fn direct_json(value: &Direct) -> String {
    let mut writer = BoundedWriter::new(1024);
    let mut serializer = serde_json::Serializer::new(&mut writer);
    let mut state = serializer.serialize_struct("Direct", 1).unwrap();
    apply_direct(
        serde::ser::SerializeMap::serialize_entry::<str, Reward>,
        &mut state,
        "reward",
        &value.0,
    )
    .unwrap();
    state.end().unwrap();
    String::from_utf8(writer.into_bytes()).unwrap()
}

#[inline(never)]
pub fn referenced_json(value: &Referenced) -> String {
    let mut writer = BoundedWriter::new(1024);
    let mut serializer = serde_json::Serializer::new(&mut writer);
    let mut state = serializer.serialize_struct("Referenced", 1).unwrap();
    apply_referenced(
        serde::ser::SerializeMap::serialize_entry::<str, &Reward>,
        &mut state,
        "reward",
        &&value.0,
    )
    .unwrap();
    state.end().unwrap();
    String::from_utf8(writer.into_bytes()).unwrap()
}
