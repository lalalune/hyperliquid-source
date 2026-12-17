use serde::Serialize;
#[path = "../RE-004-fees-day-pretty/daily.rs"]
#[allow(dead_code)]
mod daily;
#[path = "../RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs"]
#[allow(dead_code)]
mod maps;
use maps::L1Map;
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
pub mod record {
    use super::*;
    fn none<T: PartialEq>(v: &Option<T>) -> bool {
        v == &None
    }
    fn empty<K: PartialEq, V: PartialEq>(m: &L1Map<K, V>) -> bool {
        *m == L1Map::Small(Default::default())
    }
    #[derive(Serialize)]
    pub struct Address(pub [u8; 20]);
    #[derive(Serialize)]
    pub struct FeeRow {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub r: Option<Address>,
        #[serde(rename = "F", skip_serializing_if = "none")]
        pub f: Option<daily::vip::DayParent>,
        #[serde(skip_serializing_if = "empty")]
        pub m: L1Map<u64, [u64; 3]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub l: Option<chrono::NaiveDate>,
        #[serde(rename = "T", skip_serializing_if = "empty")]
        pub t: L1Map<u64, [u64; 6]>,
    }
}
use record::FeeRow;
fn main() {
    let value = std::hint::black_box(FeeRow {
        r: None,
        f: None,
        m: L1Map::Small(Default::default()),
        l: None,
        t: L1Map::Small(Default::default()),
    });
    let row = std::hint::black_box(std::slice::from_ref(&value));
    std::hint::black_box(serde_json::to_vec_pretty(&row).unwrap());
    let mut owned = rmp_serde::Serializer::new(Vec::new());
    row.serialize(&mut owned).unwrap();
    std::hint::black_box(owned.into_inner());
    let mut v = Vec::new();
    row.serialize(&mut rmp_serde::Serializer::new(&mut v))
        .unwrap();
    std::hint::black_box(v);
}

// Implement equality locally to keep the previous packet immutable.
// Only the comparison with None is used in the serializer.
impl PartialEq for daily::vip::DayParent {
    fn eq(&self, other: &Self) -> bool {
        self.r == other.r
            && self.b.0 == other.b.0
            && self.s == other.s
            && match (&self.t, &other.t) {
                (None, None) => true,
                (Some(a), Some(b)) => a.b == b.b && a.n == b.n && a.e == b.e,
                _ => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use daily::vip::{DayParent, FeeRateMap, Frac};
    use std::mem::{offset_of, size_of};
    #[test]
    fn layout() {
        assert_eq!(size_of::<FeeRow>(), 224);
        assert_eq!(
            [
                offset_of!(FeeRow, f),
                offset_of!(FeeRow, m),
                offset_of!(FeeRow, t),
                offset_of!(FeeRow, l),
                offset_of!(FeeRow, r)
            ],
            [0, 128, 160, 192, 196]
        );
        assert_eq!(size_of::<(u64, [u64; 3])>(), 32);
        assert_eq!(size_of::<(u64, [u64; 6])>(), 56);
    }
    fn rows<const N: usize>(present: bool, tree: bool) -> L1Map<u64, [u64; N]> {
        let it = present.then_some((1, [2; N])).into_iter();
        if tree {
            L1Map::Large(it.collect())
        } else {
            L1Map::Small(it.collect())
        }
    }
    #[test]
    fn all_subsets() {
        for tree in [false, true] {
            for mask in 0u32..32 {
                let row = FeeRow {
                    r: (mask & 1 != 0).then_some(record::Address([7; 20])),
                    f: (mask & 2 != 0).then_some(DayParent {
                        r: FeeRateMap { rates: [0.; 4] },
                        b: Frac(0.),
                        t: None,
                        s: -0.,
                    }),
                    m: rows(mask & 4 != 0, tree),
                    l: (mask & 8 != 0)
                        .then(|| chrono::NaiveDate::from_ymd_opt(2024, 2, 29).unwrap()),
                    t: rows(mask & 16 != 0, tree),
                };
                let mut a = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
                row.serialize(&mut a).unwrap();
                let named = a.into_inner();
                let mut b = Vec::new();
                row.serialize(&mut rmp_serde::Serializer::new(&mut b).with_struct_map())
                    .unwrap();
                assert_eq!(b, named);
                assert_eq!(named[0], 0x80 + mask.count_ones() as u8);
                let mut tuple = Vec::new();
                row.serialize(&mut rmp_serde::Serializer::new(&mut tuple))
                    .unwrap();
                assert_eq!(tuple[0], 0x90 + mask.count_ones() as u8);
                let mut pos = 1;
                for (i, &k) in b"rFmlT".iter().enumerate() {
                    if mask & (1 << i) == 0 {
                        continue;
                    }
                    assert_eq!(&named[pos..pos + 2], &[0xa1, k]);
                    pos += 2;
                    match k {
                        b'r' => pos += 23,
                        b'F' => {
                            assert_eq!(named[pos], 0x80);
                            pos += 1
                        }
                        b'm' => pos += 7,
                        b'l' => {
                            assert_eq!(&named[pos..pos + 11], b"\xaa2024-02-29");
                            pos += 11
                        }
                        b'T' => pos += 10,
                        _ => unreachable!(),
                    }
                }
                assert_eq!(pos, named.len());
            }
        }
    }
}
