mod allocator {
    include!("allocator.rs");
}

use alloy_primitives::B256;
use chrono::NaiveDateTime;
use key::Key;
use record_writer::RecordWriter;
use serde::Serialize;

mod liner;
mod record_writer;
mod cadence {
    pub use node115_base::cadence::FlushGate;
}
mod build_mode {
    pub use node115_base::build_mode::cached_arguments;
}

mod key {
    use super::*;

    pub struct Key<T>(pub T);

    impl<T: Serialize> Serialize for Key<T> {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.serialize(s)
        }
    }
}

pub struct Code(revm_bytecode::Bytecode);

impl Serialize for Code {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bytes = self.0.original_bytes();
        let text = alloy_primitives::hex::encode_prefixed(bytes.as_ref());
        s.serialize_str(&text)
    }
}

// Put the buffered writer in a separate codegen unit. As in
// node115_base::record_writer, a write error still reaches the time gate.
mod append {
    use super::*;
    use std::io::Write;

    #[inline(never)]
    pub(super) fn write(stream: &mut RecordWriter, t: &NaiveDateTime, b: &[u8]) {
        if let Err(error) = stream.stream.writer().write_all(b) {
            drop(error)
        }
        if stream.gate.tick(t) {
            if let Err(error) = stream.stream.writer().flush() {
                drop(error)
            }
        }
    }

    // Retain pointer-based cleanup in this unit.
    #[unsafe(no_mangle)]
    pub fn error_dropper() -> unsafe fn(*mut std::io::Error) {
        std::ptr::drop_in_place
    }
}

#[inline(never)]
fn frame<T: Serialize>(stream: &mut RecordWriter, t: &NaiveDateTime, row: &T) {
    let Ok(mut text) = serde_json::to_string(row) else {
        return;
    };
    let now = *t;
    lf::append(&mut text);
    append::write(stream, &now, text.as_bytes())
}

#[unsafe(no_mangle)]
pub fn contract(stream: &mut RecordWriter, t: &NaiveDateTime, row: &(Key<B256>, (), &Code)) {
    frame(stream, t, row)
}

// Retain by-value cleanup in the framing unit.
#[unsafe(no_mangle)]
pub fn io(x: std::io::Error) {
    drop(x)
}

#[cfg(test)]
#[test]
fn original_code() {
    use revm_bytecode::{Bytecode, primitives::Bytes};
    let path = std::env::current_dir().unwrap().join("contracts");
    assert!(!path.exists());
    let mut stream = RecordWriter::open(path.to_str().unwrap().to_owned());
    let t = chrono::DateTime::from_timestamp(1_700_000_000, 0)
        .unwrap()
        .naive_utc();
    let mut expected = String::new();
    for n in [0, 1, 15, 16, 17, 31, 32, 33, 129] {
        let code = Code(Bytecode::new_raw_checked(Bytes::from(vec![0x7f; n])).unwrap());
        contract(&mut stream, &t, &(Key(B256::repeat_byte(0xab)), (), &code));
        expected.push_str(&format!("[\"0x{}\",null,\"0x{}\"]\n", "ab".repeat(32), "7f".repeat(n)));
    }
    struct Fail;
    impl Serialize for Fail {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("synthetic error"))
        }
    }
    frame(&mut stream, &t, &(1, Fail));
    drop(stream);
    assert_eq!(std::fs::read_to_string(path).unwrap(), expected);
}
