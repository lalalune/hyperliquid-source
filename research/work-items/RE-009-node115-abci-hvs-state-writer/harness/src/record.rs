use serde::Serialize;
use serde_json::Value;

/// Record with a value and two signature lists (0x50de520).
#[derive(Serialize)]
pub struct Record {
    hvs: Value,
    a: Vec<Row>,
    b: Vec<Row>,
}

/// Signature: two 32-byte words written as hexadecimal text, and the recovery number.
#[derive(Serialize)]
pub struct Row {
    r: Word,
    s: Word,
    v: u64,
}

pub struct Word([u64; 4]);

impl Serialize for Word {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 66];
        text[0] = b'0';
        text[1] = b'x';
        for (i, b) in self.0.iter().rev().flat_map(|w| w.to_be_bytes()).enumerate() {
            text[2 + 2 * i] = b"0123456789abcdef"[(b >> 4) as usize];
            text[3 + 2 * i] = b"0123456789abcdef"[(b & 15) as usize];
        }
        serializer.serialize_str(std::str::from_utf8(&text).unwrap_or(""))
    }
}

/// A record with many field types: further users of the field writer and of the key writer.
#[derive(Serialize)]
pub struct Wide {
    a: String,
    b: u64,
    c: bool,
    d: Option<u64>,
    e: f64,
    f: Vec<u64>,
    g: Option<String>,
    h: (u64, u64),
    i: i64,
    j: std::collections::BTreeMap<String, u64>,
}

pub struct Text(u64);

impl Serialize for Text {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{}:{}", self.0 >> 32, self.0 as u32))
    }
}

/// Second caller of the sequence writer over the same rows.
pub struct List(Vec<Row>);

impl Serialize for List {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(&self.0)
    }
}

#[derive(Serialize)]
pub struct Lists {
    a: List,
    b: Option<List>,
}
