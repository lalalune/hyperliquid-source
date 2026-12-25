mod allocator {
    include!("allocator.rs");
}

use alloy_primitives::{Address, U256};
#[cfg(account)]
use alloy_primitives::{B256, b256};
use chrono::NaiveDateTime;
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

pub struct Key(pub Address);
impl Serialize for Key {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[cfg(account)]
fn empty_hash(h: &B256) -> bool {
    *h == b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
}

#[cfg(account)]
fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    value == &T::default()
}

#[cfg(account)]
pub struct CompactAccount {
    pub b: U256,
    pub n: u64,
    pub c: B256,
}
#[cfg(account)]
impl Serialize for CompactAccount {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let len = (if is_default(&self.b) { 0 } else { 1 })
            + (if is_default(&self.n) { 0 } else { 1 })
            + (if empty_hash(&self.c) { 0 } else { 1 });
        let mut record = s.serialize_struct("DbAccountInfo", len)?;
        if !is_default(&self.b) {
            record.serialize_field("b", &self.b)?;
        }
        if !is_default(&self.n) {
            record.serialize_field("n", &self.n)?;
        }
        if !empty_hash(&self.c) {
            record.serialize_field("c", &self.c)?;
        }
        record.end()
    }
}

#[cfg(slot)]
#[derive(Serialize)]
pub struct Slot(pub Key, pub U256);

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

#[cfg(account)]
#[unsafe(no_mangle)]
pub fn account(stream: &mut RecordWriter, time: &NaiveDateTime, data: &(Key, (), &CompactAccount)) {
    frame(stream, time, data)
}

#[cfg(slot)]
#[unsafe(no_mangle)]
pub fn slot(stream: &mut RecordWriter, time: &NaiveDateTime, data: &(Slot, (), &U256)) {
    frame(stream, time, data)
}

// Retain by-value cleanup in the framing unit.
#[unsafe(no_mangle)]
pub fn io(x: std::io::Error) {
    drop(x)
}

// A second use of decimal formatting keeps the same u64 writer out of line.
#[cfg(all(account, not(single)))]
#[unsafe(no_mangle)]
pub fn pretty_account(x: &CompactAccount) -> String {
    serde_json::to_string_pretty(x).unwrap()
}

#[cfg(all(test, account))]
mod account_tests {
    use super::*;
    use std::mem::offset_of;
    #[test]
    fn account_layout() {
        assert_eq!(size_of::<CompactAccount>(), 72);
        assert_eq!(offset_of!(CompactAccount, b), 0);
        assert_eq!(offset_of!(CompactAccount, c), 32);
        assert_eq!(offset_of!(CompactAccount, n), 64);
        type Row = (Key, (), &'static CompactAccount);
        assert_eq!(offset_of!(Row, 0), 0);
        assert_eq!(offset_of!(Row, 2), 24);
    }

    #[test]
    fn all_field_subsets() {
        let path = std::env::current_dir().unwrap().join("rows");
        assert!(!path.exists());
        let t = chrono::DateTime::from_timestamp(1700000000, 0)
            .unwrap()
            .naive_utc();
        let mut writer = RecordWriter::open(path.to_str().unwrap().to_owned());
        let mut expected = String::new();
        for bits in 0..8 {
            let mut fields = Vec::new();
            let b = if bits & 1 != 0 {
                fields.push(format!(r#""b":"0x{}""#, "f".repeat(64)));
                U256::MAX
            } else {
                U256::ZERO
            };
            let n = if bits & 2 != 0 {
                fields.push(r#""n":18446744073709551615"#.to_owned());
                u64::MAX
            } else {
                0
            };
            let c = if bits & 4 != 0 {
                fields.push(format!(r#""c":"0x{}""#, "0".repeat(64)));
                B256::ZERO
            } else {
                b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
            };
            account(
                &mut writer,
                &t,
                &(
                    Key(Address::repeat_byte(0xab)),
                    (),
                    &CompactAccount { b, n, c },
                ),
            );
            expected.push_str(&format!(
                "[\"0x{}\",null,{{{}}}]\n",
                "ab".repeat(20),
                fields.join(",")
            ));
        }
        drop(writer);
        assert_eq!(std::fs::read_to_string(path).unwrap(), expected);
    }

    #[test]
    fn one_bit_from_empty() {
        let c = b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a471");
        let a = CompactAccount {
            b: U256::from(1),
            n: 1,
            c,
        };
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            r#"{"b":"0x1","n":1,"c":"0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a471"}"#
        );
    }
}

#[cfg(all(test, slot))]
mod slot_tests {
    use super::*;
    #[test]
    fn layout() {
        assert_eq!(std::mem::offset_of!(Slot, 0), 32);
        assert_eq!(std::mem::offset_of!(Slot, 1), 0);
        assert_eq!(size_of::<Slot>(), 56);
        assert_eq!(std::mem::offset_of!((Slot, (), &U256), 2), 56);
    }
    #[test]
    fn output() {
        let path = std::env::current_dir().unwrap().join("lines");
        assert!(!path.exists());
        let mut stream = RecordWriter::open(path.to_str().unwrap().to_owned());
        let t = chrono::DateTime::from_timestamp(1_700_000_000, 0)
            .unwrap()
            .naive_utc();
        let mut expected = String::new();
        let address = "ab".repeat(20);
        let wide = "f".repeat(64);
        for (key, value, a, b) in [
            (U256::ZERO, U256::from(16), "0", "10"),
            (U256::MAX, U256::MAX, wide.as_str(), wide.as_str()),
        ] {
            let slot_key = Slot(Key(Address::repeat_byte(0xab)), key);
            slot(&mut stream, &t, &(slot_key, (), &value));
            expected.push_str(&format!("[[\"0x{address}\",\"0x{a}\"],null,\"0x{b}\"]\n"));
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
}
