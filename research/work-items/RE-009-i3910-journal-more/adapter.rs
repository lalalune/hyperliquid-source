use revm_bytecode::{primitives::Bytes, Bytecode};
use serde::Deserialize;

pub struct StoredCode(pub Bytecode);

impl<'de> Deserialize<'de> for StoredCode {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Bytes::deserialize(d)?;
        Bytecode::new_raw_checked(raw)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

type Reader<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;

#[no_mangle]
pub fn retain() {
    std::hint::black_box(
        StoredCode::deserialize::<&'static mut Reader<'static>>
            as fn(&'static mut Reader<'static>) -> Result<StoredCode, rmp_serde::decode::Error>,
    );
}

#[no_mangle]
pub fn decode(input: &[u8]) -> Result<StoredCode, rmp_serde::decode::Error> {
    let mut d = rmp_serde::Deserializer::from_read_ref(input);
    d.set_max_depth(32);
    StoredCode::deserialize(&mut d)
}

// A second call context retains the shared byte visitor.
#[cfg(not(single))]
#[no_mangle]
pub fn many(input: &[u8]) -> Result<Vec<Bytes>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_and_padding() {
        for raw in [&[][..], &[0], &[0x5b], &[0x7f], &[0xe6, 0x5b]] {
            let mut encoded = vec![0xc4, raw.len() as u8];
            encoded.extend_from_slice(raw);
            let code = decode(&encoded).unwrap().0;
            assert_eq!(code.original_byte_slice(), raw);
            if raw == [0x7f] {
                assert_eq!(code.bytes_slice().len(), 34);
            }
        }
    }

    #[test]
    fn delegation_bounds() {
        for length in [22, 23, 24] {
            for version in [0, 1, 255] {
                let mut encoded = vec![0xc4, length, 0xef, 1, version];
                encoded.resize(length as usize + 2, 0xab);
                let decoded = decode(&encoded);
                if length == 23 && version == 0 {
                    assert_eq!(decoded.unwrap().0.original_byte_slice(), &encoded[2..]);
                } else {
                    assert!(decoded.is_err());
                }
            }
        }
    }

    #[test]
    fn visitor_inputs() {
        assert_eq!(decode(&[0x92, 0x5b, 0]).unwrap().0.original_byte_slice(), &[0x5b, 0]);
        assert_eq!(decode(b"\xa60x5b00").unwrap().0.original_byte_slice(), &[0x5b, 0]);
        assert_eq!(many(&[0x92, 0xc4, 1, 0x7f, 0xc4, 0]).unwrap(),
                   [Bytes::from_static(&[0x7f]), Bytes::new()]);
        for input in [&[][..], &[0xc4, 1], &[0xc1], &[0xc0], &[0x91, 0xcd, 1, 0], b"\xa40xgg"] {
            assert!(decode(input).is_err());
        }
    }
}
