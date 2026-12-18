include!("allocator.rs");
use alloy_primitives::{Address, B256, U256, b256};
use chrono::NaiveDateTime;
use node115_base::record_writer::RecordWriter;
use serde::Serialize;
pub struct Key(pub Address);
impl Serialize for Key {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
fn empty_hash(h: &B256) -> bool {
    *h == b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    value == &T::default()
}

#[cfg_attr(derived, derive(Serialize))]
pub struct CompactAccount {
    #[cfg_attr(derived, serde(skip_serializing_if = "is_default"))]
    pub b: U256,
    #[cfg_attr(derived, serde(skip_serializing_if = "is_default"))]
    pub n: u64,
    #[cfg_attr(derived, serde(skip_serializing_if = "empty_hash"))]
    pub c: B256,
}
#[cfg(not(derived))]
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
#[inline(never)]
fn write(stream: &mut RecordWriter, t: &NaiveDateTime, b: &[u8]) {
    stream.write_record(t, b)
}
#[inline(never)]
fn frame<T: Serialize>(stream: &mut RecordWriter, t: &NaiveDateTime, row: &T) {
    let Ok(mut text) = serde_json::to_string(row) else {
        return;
    };
    let now = *t;
    lf::append(&mut text);
    write(stream, &now, text.as_bytes())
}
#[unsafe(no_mangle)]
pub fn account(stream: &mut RecordWriter, time: &NaiveDateTime, data: &(Key, (), &CompactAccount)) {
    frame(stream, time, data)
}
#[unsafe(no_mangle)]
pub fn io(x: std::io::Error) {
    drop(x)
}

#[cfg(test)]
mod tests {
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
