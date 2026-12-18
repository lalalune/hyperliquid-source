include!("allocator.rs");
#[cfg(not(contract))]
use alloy_primitives::{Address, U256};
use chrono::NaiveDateTime;
use node115_base::record_writer::RecordWriter;
use serde::Serialize;

#[cfg(not(contract))]
pub struct Key(pub Address);
#[cfg(not(contract))]
impl Serialize for Key {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[cfg(not(contract))]
#[derive(Serialize)]
pub struct Slot(pub Key, pub U256);

#[cfg(contract)]
mod key {
    use super::*;
    pub struct Key<T>(pub T);
    impl<T: Serialize> Serialize for Key<T> {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.serialize(s)
        }
    }
}
#[cfg(contract)]
use alloy_primitives::B256;
#[cfg(contract)]
use key::Key;
#[cfg(contract)]
pub struct Code(revm_bytecode::Bytecode);

#[cfg(contract)]
impl Serialize for Code {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bytes = self.0.original_bytes();
        let text = alloy_primitives::hex::encode_prefixed(bytes.as_ref());
        s.serialize_str(&text)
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
#[cfg(not(any(tuple, contract)))]
type Lookup = Slot;
#[cfg(tuple)]
type Lookup = (Key, U256);

#[cfg(contract)]
#[unsafe(no_mangle)]
pub fn contract(stream: &mut RecordWriter, t: &NaiveDateTime, row: &(Key<B256>, (), &Code)) {
    frame(stream, t, row)
}
#[cfg(not(contract))]
#[unsafe(no_mangle)]
pub fn slot(stream: &mut RecordWriter, time: &NaiveDateTime, data: &(Lookup, (), &U256)) {
    frame(stream, time, data)
}

// Keep the by-value io::Error cleanup visible to the optimizer.
#[unsafe(no_mangle)]
pub fn io(x: std::io::Error) {
    drop(x)
}

#[cfg(all(test, not(contract)))]
mod tests {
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

#[cfg(all(test, contract))]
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
    for (data, hex) in [
        (vec![], String::new()),
        (vec![0x7f], "7f".into()),
        (vec![0xab; 129], "ab".repeat(129)),
    ] {
        let c = Code(Bytecode::new_raw_checked(Bytes::from(data)).unwrap());
        contract(&mut stream, &t, &(Key(B256::ZERO), (), &c));
        expected.push_str(&format!("[\"0x{}\",null,\"0x{}\"]\n", "0".repeat(64), hex));
    }
    drop(stream);
    assert_eq!(std::fs::read_to_string(path).unwrap(), expected);
}
