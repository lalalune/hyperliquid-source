include!("allocator.rs");
use revm_bytecode::Bytecode;
use serde::Serialize;

pub struct StoredCode(pub Bytecode);

impl Serialize for StoredCode {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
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

// Exercise the fallible Vec writer used by rmp-serde's own entry points.
#[no_mangle]
pub fn encode(x: &StoredCode) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(x)
}

#[no_mangle]
pub fn encode_named(x: &StoredCode) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(x)
}

#[no_mangle]
pub fn encode_pairs(x: &[(u64, StoredCode)]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(&x)
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm_bytecode::primitives::Bytes;

    fn code(data: &[u8]) -> StoredCode {
        StoredCode(Bytecode::new_raw_checked(Bytes::copy_from_slice(data)).unwrap())
    }

    #[test]
    fn original_only() {
        let x = code(&[0x7f]);
        assert!(x.0.bytecode().len() > 1);
        assert_eq!(encode(&x).unwrap(), [0xc4, 1, 0x7f]);
        assert_eq!(encode_named(&code(&[])).unwrap(), [0xc4, 0]);
        assert_eq!(encode_pairs(&[(1, x)]).unwrap(), [0x91, 0x92, 1, 0xc4, 1, 0x7f]);

        let mut delegation = vec![0xef, 1, 0];
        delegation.extend([0x11; 20]);
        let encoded = encode(&code(&delegation)).unwrap();
        assert_eq!(&encoded[..2], &[0xc4, 23]);
        assert_eq!(&encoded[2..], delegation);
        delegation.pop();
        assert!(Bytecode::new_raw_checked(delegation.into()).is_err());
    }

    #[test]
    fn binary_boundaries() {
        for (n, header) in [
            (255, vec![0xc4, 255]),
            (256, vec![0xc5, 1, 0]),
            (65535, vec![0xc5, 255, 255]),
            (65536, vec![0xc6, 0, 1, 0, 0]),
        ] {
            let mut expected = header;
            let data = vec![0x5b; n];
            expected.extend_from_slice(&data);
            assert_eq!(encode(&code(&data)).unwrap(), expected);
            assert_eq!(encode_named(&code(&data)).unwrap(), expected);
        }
    }

    #[test]
    fn readable_boundaries() {
        for (n, marker) in [
            (0, vec![0xa2]),
            (14, vec![0xbe]),
            (15, vec![0xd9, 32]),
            (126, vec![0xd9, 254]),
            (127, vec![0xda, 1, 0]),
            (32766, vec![0xda, 255, 254]),
            (32767, vec![0xdb, 0, 1, 0, 0]),
        ] {
            let mut v = Vec::new();
            code(&vec![0xab; n])
                .serialize(&mut rmp_serde::Serializer::new(&mut v).with_human_readable())
                .unwrap();
            assert_eq!(&v[..marker.len()], marker);
            assert_eq!(&v[marker.len()..], format!("0x{}", "ab".repeat(n)).as_bytes());
        }
    }
}
