//! Stand-in for the crate that owns the 0x3e0-byte archive row. The fields and `decode` only fix the size,
//! the enum niche the result uses and a drop that is not trivial; they do not describe the real row.
use table::{Error, Scan, Table, Value};

#[repr(u64)]
pub enum Kind {
    A(Vec<u8>),
    B(Vec<u8>),
}
pub struct Row {
    pub kind: Kind,
    pub dynamic: Option<Box<dyn Send>>,
    pub pad: [u64; 118],
}

impl Value for Row {
    fn decode(b: &[u8]) -> Result<Self, Error> {
        decode_row(b)
    }
}

#[inline(never)]
fn decode_row(b: &[u8]) -> Result<Row, Error> {
    let text = || String::from_utf8_lossy(b).into_owned();
    let pad = [b.len() as u64; 118];
    match b.len() {
        0 => Err(Error::BadKey),
        1 => Err(Error::Missing),
        2 => Err(Error::Text(text())),
        3 => Err(Error::Decode(text())),
        n if n & 1 == 0 => Ok(Row { kind: Kind::A(b.to_vec()), dynamic: None, pad }),
        _ => Ok(Row { kind: Kind::B(b.to_vec()), dynamic: Some(Box::new(b.to_vec())), pad }),
    }
}

#[no_mangle]
pub fn scan(t: &Table<(), u64>, q: &Scan<u64>) -> Vec<Row> {
    t.scan::<Row>((), q)
}

/// A second user of the key builder and the decoder, as the point read is in #115.
#[no_mangle]
pub fn point(t: &Table<(), u64>, height: u64, b: &[u8]) -> Option<Row> {
    let key = t.row_key((), height);
    if key.len() > b.len() {
        return None;
    }
    Row::decode(b).ok()
}
