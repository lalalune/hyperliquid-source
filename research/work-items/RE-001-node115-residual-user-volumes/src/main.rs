use serde::Serialize;
use std::hint::black_box;
fn empty<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}
#[derive(Serialize, Default, PartialEq)]
struct ScaledVlm(u64);
#[derive(Serialize, Default, PartialEq)]
struct RawVlm(u64);
#[derive(Serialize)]
struct PairAC {
    #[serde(skip_serializing_if = "empty")]
    a: ScaledVlm,
    #[serde(skip_serializing_if = "empty")]
    c: ScaledVlm,
}
#[derive(Serialize)]
struct PairSR {
    #[serde(skip_serializing_if = "empty")]
    s: ScaledVlm,
    #[serde(skip_serializing_if = "empty")]
    r: RawVlm,
}
#[derive(Serialize)]
struct UserBalance {
    #[serde(skip_serializing_if = "empty")]
    t: u64,
    #[serde(skip_serializing_if = "empty")]
    h: u64,
    #[serde(skip_serializing_if = "empty")]
    e: u64,
}
type Owned = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(Vec::<u64>::reserve as *const ());
    black_box(UserBalance::serialize::<&mut Owned> as *const ());
    black_box(PairAC::serialize::<&mut Owned> as *const ());
    black_box(PairSR::serialize::<&mut Owned> as *const ());
    black_box(rmp::encode::write_map_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    fn append(n: u64, out: &mut Vec<u8>) {
        match n {
            0..128 => out.push(n as u8),
            128..256 => out.extend([0xcc, n as u8]),
            256..65536 => {
                out.push(0xcd);
                out.extend((n as u16).to_be_bytes());
            }
            65536..4294967296 => {
                out.push(0xce);
                out.extend((n as u32).to_be_bytes());
            }
            _ => {
                out.push(0xcf);
                out.extend(n.to_be_bytes());
            }
        }
    }
    fn check<const N: usize>(value: impl Serialize, keys: &[u8; N], numbers: [u64; N]) {
        let len = numbers.iter().filter(|n| **n != 0).count() as u8;
        let mut map = vec![0x80 + len];
        let mut array = vec![0x90 + len];
        for (&key, n) in keys.iter().zip(numbers) {
            if n != 0 {
                map.extend([0xa1, key]);
                append(n, &mut map);
                append(n, &mut array);
            }
        }
        assert_eq!(rmp_serde::to_vec_named(&value).unwrap(), map);
        assert_eq!(rmp_serde::to_vec(&value).unwrap(), array);
        for capacity in [0, 1, 2, 3, 12, 13, 23] {
            let mut s = Owned::new(Vec::with_capacity(capacity)).with_struct_map();
            value.serialize(&mut s).unwrap();
            assert_eq!(s.into_inner(), map);
        }
    }
    #[test]
    fn balances() {
        assert_eq!(std::mem::size_of::<UserBalance>(), 24);
        let values = [0, 1, 128, 256, 65536, 1 << 32, u64::MAX];
        for t in values {
            for h in values {
                for e in values {
                    check(UserBalance { t, h, e }, b"the", [t,h,e]);
                }
            }
        }
    }
    #[test]
    fn boundaries() {
        let cases = [
            0,
            1,
            127,
            128,
            255,
            256,
            65535,
            65536,
            4294967295,
            4294967296,
            u64::MAX,
        ];
        for x in cases {
            for y in cases {
                check(
                    PairAC {
                        a: ScaledVlm(x),
                        c: ScaledVlm(y),
                    },
                    b"ac",
                    [x, y],
                );
                check(
                    PairSR {
                        s: ScaledVlm(x),
                        r: RawVlm(y),
                    },
                    b"sr",
                    [x, y],
                );
            }
        }
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(
            (
                size_of::<PairAC>(),
                offset_of!(PairAC, a),
                offset_of!(PairAC, c)
            ),
            (16, 0, 8)
        );
        assert_eq!(
            (
                size_of::<PairSR>(),
                offset_of!(PairSR, s),
                offset_of!(PairSR, r)
            ),
            (16, 0, 8)
        );
        assert_eq!(size_of::<Result<(), rmp_serde::encode::Error>>(), 24);
    }
}
