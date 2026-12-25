#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alloy_primitives::B256;
use base::records::{put, renew, Liner};
use chrono::NaiveDateTime;
use revm_bytecode::Bytecode;
use serde::Serialize;
use std::hint::black_box;

pub struct Code(pub Bytecode);

impl Serialize for Code {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bytes = self.0.original_bytes();
        let text = alloy_primitives::hex::encode_prefixed(bytes.as_ref());
        s.serialize_str(&text)
    }
}

macro_rules! keep {
    ($($module:ident)*) => { $(
        black_box([
            base::$module::f0, base::$module::f1, base::$module::f2, base::$module::f3, base::$module::f4,
            base::$module::f5, base::$module::f6, base::$module::f7, base::$module::f8, base::$module::f9,
        ]);
    )* };
}

fn main() {
    keep!(metrics records);
    let mut liner = Liner::new(String::from("/dev/null"));
    let t: NaiveDateTime = chrono::DateTime::from_timestamp(1_700_000_000, 0)
        .unwrap()
        .naive_utc();
    let bc = Bytecode::new_raw_checked(alloy_primitives::Bytes::from_static(&[0x60, 0x00])).unwrap();
    let code = Code(bc);
    let key = black_box(B256::ZERO);
    put(&mut liner, &t, &(key, (), &code));
    renew(&mut liner, &key);
    base::metrics::discard("/dev/null");
    let _ = black_box(base::records::create("/dev/null"));
    black_box(&mut liner);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Bytes;

    #[test]
    fn frame_serializes_original_bytecode_json_line() {
        let dir = std::env::temp_dir().join(format!(
            "hl115_const_hex_frame_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("contracts.jsonl");

        let t = chrono::DateTime::from_timestamp(1_700_000_000, 0)
            .unwrap()
            .naive_utc();
        // Trailing PUSH32 (0x7f) distinguishes original_bytes (1 byte) from padded analyzed bytecode.
        let bc_push = Bytecode::new_raw_checked(Bytes::from_static(&[0x7f])).unwrap();
        assert!(bc_push.bytecode().len() > 1);
        let bc_empty = Bytecode::new_raw_checked(Bytes::new()).unwrap();

        let key = B256::repeat_byte(0xab);
        {
            let mut liner = Liner::new(path.to_str().unwrap().to_string());
            put(&mut liner, &t, &(key, (), &Code(bc_push)));
            put(&mut liner, &t, &(B256::ZERO, (), &Code(bc_empty)));
            liner.flush();
        }

        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(contents.ends_with('\n'));
        assert_eq!(
            lines[0],
            format!("[\"{:#x}\",null,\"0x7f\"]", key)
        );
        assert_eq!(
            lines[1],
            format!("[\"{:#x}\",null,\"0x\"]", B256::ZERO)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
