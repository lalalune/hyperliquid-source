//! RE-007 #3916, #115 ReferenceOracle MessagePack binary fallback.
//! Layout and unsigned-byte models only. Other marker paths are outside this probe.
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;

use l1_map::L1Map;
use rmp_serde::decode::Error;
use serde::Deserialize;
use serde::de::{self, Unexpected, Visitor};
use std::collections::btree_map::IntoIter;
use std::fmt;
use std::hint::black_box;
use std::marker::PhantomData;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The byte specialization can never construct a map. The two distinct key
// and value pairs still select the appropriate cleanup for each result.
impl<'de, K, V> Deserialize<'de> for L1Map<K, V> {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);

        impl<'de, K, V> Visitor<'de> for Rows<K, V> {
            type Value = L1Map<K, V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map or a sequence of tuples")
            }
        }

        d.deserialize_any(Rows(PhantomData))
    }
}

// Representative layouts. The U8 visitor alone cannot distinguish all key
// and value splits with the same stride.
type OracleKey = [u64; 2];
type Address = [u8; 20];
type Time = [u32; 3];
type ConfigChange = [u64; 5];

#[repr(C)]
struct Tracker {
    latest: L1Map<Address, [u64; 3]>,
    tail: [u64; 3],
}

struct ReferenceOracleConfigs {
    kto: L1Map<OracleKey, ConfigChange>,
    d: [u64; 3],
}

impl<'de> Deserialize<'de> for ReferenceOracleConfigs {
    #[inline(always)]
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Config;
        impl<'de> Visitor<'de> for Config {
            type Value = ReferenceOracleConfigs;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("struct ReferenceOracleConfigs")
            }

            #[inline(always)]
            fn visit_u8<E: de::Error>(self, byte: u8) -> Result<Self::Value, E> {
                Err(E::invalid_type(Unexpected::Unsigned(byte.into()), &self))
            }
        }
        d.deserialize_any(Config)
    }
}

#[derive(Deserialize)]
struct ReferenceOracle {
    ktm: L1Map<OracleKey, Tracker>,
    utl: L1Map<Address, Time>,
    roc: ReferenceOracleConfigs,
    #[serde(default)]
    pxdg: L1Map<OracleKey, [u64; 4]>,
}

fn read(wire: &[u8]) -> Result<ReferenceOracle, Error> {
    rmp_serde::from_slice(wire)
}

fn main() {
    // Model other users of the second map. Keeping insert changes the
    // ThinLTO partition of the tree iterators and deque drop.
    #[cfg(not(drop_only))]
    black_box(L1Map::<Address, Time>::insert as *const ());
    black_box(read as fn(_) -> _);
    black_box(IntoIter::<Address, Time>::next as *const ());
    black_box(<Error as de::Error>::invalid_length as fn(usize, &dyn de::Expected) -> Error);
}

#[cfg(test)]
mod tests {
    use super::*;
    use de::value::{SeqAccessDeserializer, SeqDeserializer, U8Deserializer};
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        type Bytes<'a> = SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
        assert_eq!(size_of::<Bytes>(), 24);
        assert_eq!(size_of::<Error>(), 32);
        assert_eq!(size_of::<Result<L1Map<OracleKey, Tracker>, Error>>(), 40);
        assert_eq!(size_of::<(OracleKey, Tracker)>(), 72);
        assert_eq!(
            offset_of!((OracleKey, Tracker), 1) + offset_of!(Tracker, latest),
            16
        );
        assert_eq!(size_of::<(Address, [u64; 3])>(), 48);
        assert_eq!(size_of::<(Address, Time)>(), 32);
        assert_eq!(size_of::<(OracleKey, ConfigChange)>(), 56);
        assert_eq!(size_of::<ReferenceOracleConfigs>(), 56);
        assert_eq!(offset_of!(ReferenceOracle, pxdg), 120);
        assert_eq!(size_of::<ReferenceOracle>(), 152);
    }

    fn reject(payload: &[u8]) -> String {
        let seq = SeqDeserializer::<_, Error>::new(payload.iter().copied());
        let failure = ReferenceOracle::deserialize(SeqAccessDeserializer::new(seq))
            .err()
            .unwrap()
            .to_string();
        for (tag, width) in [(0xc4, 1), (0xc5, 2), (0xc6, 4)] {
            if payload.len() >= 1usize << (width * 8) {
                continue;
            }
            let mut wire = vec![tag];
            wire.extend_from_slice(&payload.len().to_be_bytes()[8 - width..]);
            wire.extend_from_slice(payload);
            assert_eq!(read(&wire).err().unwrap().to_string(), failure);
            wire.pop();
            assert!(matches!(
                read(&wire),
                Err(Error::InvalidDataRead(_) | Error::InvalidMarkerRead(_))
            ));
        }
        failure
    }

    #[test]
    fn retained_map_specialization() {
        let mut rows = L1Map::<Address, Time>::default();
        for n in 0..=64 {
            assert_eq!(rows.insert([n; 20], [n.into(); 3]), None);
        }
        assert!(rows.is_large());
        assert_eq!(rows.insert([64; 20], [1; 3]), Some([64; 3]));
        assert_eq!(rows.len(), 65);
    }

    #[test]
    fn binary_inputs() {
        assert_eq!(
            reject(&[]),
            "invalid length 0, expected struct ReferenceOracle with 4 elements"
        );
        for byte in 0..=255 {
            let expected =
                format!("invalid type: integer `{byte}`, expected a map or a sequence of tuples");
            assert_eq!(reject(&[byte]), expected);
            assert_eq!(reject(&[byte, 255, 0, 1]), expected);
        }
        for length in [255, 256, 65535, 65536] {
            assert_eq!(reject(&vec![128; length]), reject(&[128]));
        }
    }

    #[test]
    fn isolated_later_fields() {
        for byte in 0..=255 {
            let de = || U8Deserializer::<Error>::new(byte);
            assert_eq!(
                L1Map::<Address, Time>::deserialize(de())
                    .err()
                    .unwrap()
                    .to_string(),
                format!("invalid type: integer `{byte}`, expected a map or a sequence of tuples")
            );
            assert_eq!(
                ReferenceOracleConfigs::deserialize(de())
                    .err()
                    .unwrap()
                    .to_string(),
                format!("invalid type: integer `{byte}`, expected struct ReferenceOracleConfigs")
            );
        }
    }
}
