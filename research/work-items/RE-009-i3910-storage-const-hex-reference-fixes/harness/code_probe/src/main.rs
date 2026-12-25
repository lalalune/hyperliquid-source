#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alloy_primitives::{Address, Bytes, FixedBytes, B256};
use revm_bytecode::Bytecode;
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;

mod code {
    use super::*;

    pub struct StoredCode(pub Bytecode);

    impl Serialize for StoredCode {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let bytes = self.0.original_bytes();
            let bytes: &[u8] = bytes.as_ref();
            if s.is_human_readable() {
                let text = alloy_primitives::hex::encode_prefixed(bytes);
                s.serialize_str(&text)
            } else {
                s.serialize_bytes(bytes)
            }
        }
    }

    #[inline(never)]
    pub fn pad(a: &str, b: f64, c: u64) -> String {
        black_box(format!("{a}{b}{c}{a:?}{b:?}{c:?}{a:>6}{b:.6}{c:x}"))
    }
}

mod bulk_a {
    use super::*;

    #[inline(never)]
    pub fn ex<T: Serialize>(v: &T) {
        let _ = black_box(rmp_serde::to_vec(black_box(v)));
    }

    #[inline(never)]
    pub fn run() {
        ex(&FixedBytes::<4>::ZERO);
        ex(&FixedBytes::<8>::ZERO);
        ex(&FixedBytes::<16>::ZERO);
        ex(&Address::ZERO);
        ex(&B256::ZERO);
        ex(&FixedBytes::<64>::ZERO);
        ex(&Bytes::from_static(&[1, 2, 3]));
        ex(&vec![Address::ZERO]);
        ex(&vec![B256::ZERO]);
        ex(&vec![Bytes::from_static(&[4, 5])]);
        ex(&String::from("hello"));
        let _ = black_box(rmp_serde::to_vec_named(&String::from("world")));
        let mut bm: BTreeMap<B256, Bytes> = BTreeMap::new();
        bm.insert(B256::ZERO, Bytes::from_static(&[1, 2, 3]));
        ex(&bm);
        let mut hm: HashMap<String, String> = HashMap::new();
        hm.insert("a".into(), "b".into());
        ex(&hm);
        let _ = black_box(rmp_serde::to_vec_named(&hm));
        let _ = black_box(rmp_serde::from_slice::<BTreeMap<String, Vec<u8>>>(black_box(b"\x80")));
        let _ = black_box(rmp_serde::from_slice::<HashMap<String, String>>(black_box(b"\x80")));
    }
}

fn main() {
    let bc = Bytecode::new_raw_checked(Bytes::from_static(&[0x60, 0x00])).unwrap();
    let sc = black_box(code::StoredCode(bc));
    let _ = black_box(rmp_serde::to_vec(&sc));
    black_box(code::pad("x", 1.0, 2));
    bulk_a::run();
}

#[cfg(test)]
mod tests {
    use super::code::StoredCode;
    use super::*;

    fn mk(data: &[u8]) -> StoredCode {
        StoredCode(Bytecode::new_raw_checked(Bytes::copy_from_slice(data)).unwrap())
    }

    #[test]
    fn stored_code_preserves_original_bytes_and_delegation() {
        let trailing_push = mk(&[0x7f]);
        assert!(trailing_push.0.bytecode().len() > 1);
        assert_eq!(rmp_serde::to_vec(&trailing_push).unwrap(), [0xc4, 1, 0x7f]);
        assert_eq!(rmp_serde::to_vec(&mk(&[])).unwrap(), [0xc4, 0]);

        let mut delegation = vec![0xef, 0x01, 0x00];
        delegation.extend([0x11; 20]);
        let enc = rmp_serde::to_vec(&mk(&delegation)).unwrap();
        assert_eq!(&enc[..2], &[0xc4, 23]);
        assert_eq!(&enc[2..], delegation.as_slice());

        delegation.pop();
        assert!(Bytecode::new_raw_checked(delegation.into()).is_err());
    }

    #[test]
    fn stored_code_msgpack_bin_boundaries() {
        for (n, header) in [
            (255usize, vec![0xc4, 255]),
            (256, vec![0xc5, 1, 0]),
            (65535, vec![0xc5, 255, 255]),
            (65536, vec![0xc6, 0, 1, 0, 0]),
        ] {
            let data = vec![0x5b; n];
            let mut expected = header;
            expected.extend_from_slice(&data);
            assert_eq!(rmp_serde::to_vec(&mk(&data)).unwrap(), expected);
        }
    }

    #[test]
    fn stored_code_human_readable_hex_prefixed() {
        for (input, expected) in [
            (&[][..], "0x"),
            (&[0x00, 0xab, 0xcd, 0xff][..], "0x00abcdff"),
        ] {
            let mut v = Vec::new();
            mk(input)
                .serialize(&mut rmp_serde::Serializer::new(&mut v).with_human_readable())
                .unwrap();
            assert_eq!(v[0] as usize, 0xa0 + expected.len());
            assert_eq!(&v[1..], expected.as_bytes());
        }
    }
}
