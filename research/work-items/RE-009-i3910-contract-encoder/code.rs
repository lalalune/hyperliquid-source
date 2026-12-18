// Compile-only allocator ABI shared with the DB probes. Tests use the system allocator.
include!("allocator.rs");
use revm_bytecode::Bytecode;
use serde::Serialize;
pub struct StoredCode(pub Bytecode);
impl Serialize for StoredCode {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(derived)]
        return self.0.original_bytes().serialize(s);
        #[cfg(not(derived))]
        {
            let bytes = self.0.original_bytes();
            let bytes: &[u8] = bytes.as_ref();
            if s.is_human_readable() {
                let text = alloy_primitives::hex::encode_prefixed(bytes);
                s.serialize_str(&text)
            } else {
                binary(s, bytes)
            }
        }
    }
}
type Output<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;
#[no_mangle]
pub fn encode(x: &StoredCode, s: &mut Output) -> Result<(), rmp_serde::encode::Error> {
    x.serialize(s)
}
#[no_mangle]
pub fn retain() {
    std::hint::black_box(StoredCode::serialize::<&mut Output> as *const ());
}
#[cfg(not(derived))]
#[inline(never)]
fn binary<S: serde::Serializer>(s: S, data: &[u8]) -> Result<S::Ok, S::Error> {
    s.serialize_bytes(data)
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
        // A trailing PUSH32 makes the difference between analyzed and original bytes visible.
        let x = code(&[0x7f]);
        assert!(x.0.bytecode().len() > 1);
        assert_eq!(rmp_serde::to_vec(&x).unwrap(), [0xc4, 1, 0x7f]);
        assert_eq!(rmp_serde::to_vec(&code(&[])).unwrap(), [0xc4, 0]);
        let mut delegation = vec![0xef, 1, 0];
        delegation.extend([0x11; 20]);
        let encoded = rmp_serde::to_vec(&code(&delegation)).unwrap();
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
            assert_eq!(rmp_serde::to_vec(&code(&data)).unwrap(), expected);
        }
    }
    #[test]
    fn readable() {
        for (input, expected) in [(&[][..], "0x"), (&[0, 0xab, 0xcd, 0xff][..], "0x00abcdff")] {
            let mut v = Vec::new();
            code(input)
                .serialize(&mut rmp_serde::Serializer::new(&mut v).with_human_readable())
                .unwrap();
            assert_eq!(v[0] as usize, 0xa0 + expected.len());
            assert_eq!(&v[1..], expected.as_bytes());
        }
    }
}
