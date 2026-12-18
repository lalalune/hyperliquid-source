#![forbid(unsafe_code)]
//! Node #115 fee bucket wire representation, RE-004-i3913-b-bucket.
//! The key names are case sensitive. Their business meanings remain open.
use serde::Serialize;

fn zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct UserFeeBucket {
    #[serde(rename = "V", skip_serializing_if = "zero")]
    pub v: u64,
    #[serde(rename = "U", skip_serializing_if = "zero")]
    pub u: u64,
    #[serde(rename = "C", skip_serializing_if = "zero")]
    pub c: u64,
    #[serde(skip_serializing_if = "zero")]
    pub r: u64,
    #[serde(rename = "F", skip_serializing_if = "zero")]
    pub f: u64,
    #[serde(rename = "T", skip_serializing_if = "zero")]
    pub t: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(bucket: UserFeeBucket, named: bool) -> Vec<u8> {
        let mut serializer = rmp_serde::Serializer::new(Vec::new());
        if named {
            let mut map = serializer.with_struct_map();
            bucket.serialize(&mut map).unwrap();
            map.into_inner()
        } else {
            bucket.serialize(&mut serializer).unwrap();
            serializer.into_inner()
        }
    }

    #[test]
    fn all_presence_masks_preserve_key_order_and_compact_count() {
        for mask in 0u8..64 {
            let [v, u, c, r, f, t] = std::array::from_fn(|i| u64::from(mask & (1 << i)));
            let bucket = UserFeeBucket { v, u, c, r, f, t };
            let count = mask.count_ones() as u8;
            let mut map = vec![0x80 + count];
            let mut array = vec![0x90 + count];
            for (i, key) in b"VUCrFT".iter().enumerate() {
                let bit = 1 << i;
                if mask & bit != 0 {
                    map.extend([0xa1, *key, bit]);
                    array.push(bit);
                }
            }
            assert_eq!(encode(bucket, true), map);
            assert_eq!(encode(bucket, false), array);
        }
    }

    #[test]
    fn unsigned_width_transitions() {
        let bucket = UserFeeBucket {
            v: 127,
            u: 128,
            c: 256,
            r: 65536,
            f: 1 << 32,
            t: u64::MAX,
        };
        let mut expected = vec![0x96, 127, 0xcc, 128, 0xcd, 1, 0, 0xce, 0, 1, 0, 0, 0xcf];
        expected.extend((1u64 << 32).to_be_bytes());
        expected.push(0xcf);
        expected.extend(u64::MAX.to_be_bytes());
        assert_eq!(encode(bucket, false), expected);
    }
}
