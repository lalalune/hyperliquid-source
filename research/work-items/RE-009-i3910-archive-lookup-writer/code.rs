include!("allocator.rs");
use serde::Serialize;

#[cfg_attr(test, derive(serde::Deserialize, Debug, PartialEq))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmTxLookup {
    pub block_number: u64,
    pub index: u64,
}
type Output<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;
#[no_mangle]
pub fn encode(x: &EvmTxLookup, s: &mut Output) -> Result<(), rmp_serde::encode::Error> {
    x.serialize(s)
}
#[no_mangle]
pub fn retain() -> *const () {
    EvmTxLookup::serialize::<&mut Output> as *const ()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmp_serde::{from_slice, to_vec, to_vec_named};

    #[test]
    fn table_formats() {
        let value = EvmTxLookup {
            block_number: 128,
            index: 0,
        };
        let mut buf = Vec::new();
        encode(&value, &mut Output::new(&mut buf)).unwrap();
        assert_eq!(buf, [0x92, 0xcc, 128, 0]);
        assert_eq!(
            to_vec_named(&value).unwrap(),
            b"\x82\xabblockNumber\xcc\x80\xa5index\x00"
        );
    }

    #[test]
    fn round_trip() {
        for n in [
            0,
            127,
            128,
            255,
            256,
            65535,
            65536,
            u32::MAX as u64,
            1u64 << 32,
            u64::MAX,
        ] {
            let value = EvmTxLookup {
                block_number: n,
                index: !n,
            };
            for data in [to_vec(&value).unwrap(), to_vec_named(&value).unwrap()] {
                assert_eq!(from_slice::<EvmTxLookup>(&data).unwrap(), value);
                for cut in 0..data.len() {
                    assert!(from_slice::<EvmTxLookup>(&data[..cut]).is_err());
                }
            }
        }
    }

    #[test]
    fn short_writer() {
        let value = EvmTxLookup {
            block_number: 1,
            index: 2,
        };
        for named in [true, false] {
            let bytes = if named {
                to_vec_named(&value)
            } else {
                to_vec(&value)
            }
            .unwrap();
            for n in 0..bytes.len() {
                let mut buf = vec![0; n];
                let mut out = rmp_serde::Serializer::new(buf.as_mut_slice());
                let result = if named {
                    value.serialize(&mut out.with_struct_map())
                } else {
                    value.serialize(&mut out)
                };
                assert!(result.is_err());
                assert_eq!(&buf, &bytes[..n]);
            }
        }
    }
}
