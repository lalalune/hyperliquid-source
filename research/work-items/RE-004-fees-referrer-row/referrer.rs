//! RE-004 #3913. Referrer-state writer probe for node 115.
#![forbid(unsafe_code)]
use serde::Serialize;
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
include!("../RE-004-fees-referral-time/timed.rs");
impl PartialEq for Timed {
    fn eq(&self, other: &Self) -> bool {
        self.t == other.t
    }
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 42];
        text[..2].copy_from_slice(b"0x");
        for (out, byte) in text[2..].chunks_exact_mut(2).zip(&self.0) {
            let digits = b"0123456789abcdef";
            out[0] = digits[(byte >> 4) as usize];
            out[1] = digits[(byte & 15) as usize];
        }
        s.serialize_str(std::str::from_utf8(&text).unwrap())
    }
}
type Entries = L1Map<Address, Timed>;
fn empty(m: &Entries) -> bool {
    *m == L1Map::Small(Default::default())
}
#[derive(Serialize)]
pub struct Referrer {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub c: String,
    #[serde(skip_serializing_if = "epoch")]
    pub n: u64,
    #[serde(skip_serializing_if = "empty")]
    pub s: Entries,
    #[serde(skip_serializing_if = "epoch")]
    pub b: u64,
    #[serde(skip_serializing_if = "epoch")]
    pub n_per_bucket: u64,
}
fn main() {
    let value = std::hint::black_box(Referrer {
        c: String::new(),
        n: 0,
        s: L1Map::Small(Default::default()),
        b: 0,
        n_per_bucket: 0,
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

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn offsets() {
        assert_eq!(size_of::<Referrer>(), 80);
        assert_eq!(
            [
                offset_of!(Referrer, c),
                offset_of!(Referrer, n),
                offset_of!(Referrer, s),
                offset_of!(Referrer, b),
                offset_of!(Referrer, n_per_bucket)
            ],
            [0, 56, 24, 64, 72]
        );
        assert_eq!(size_of::<(Address, Timed)>(), 32);
        assert_eq!(offset_of!((Address, Timed), 1), 20);
    }

    #[test]
    fn subsets_and_width_boundaries() {
        for tree in [false, true] {
            for mask in 0u8..32 {
                let has = |bit: u8| mask & (1u8 << bit) != 0;
                let entries = has(2)
                    .then_some((Address([0x0b; 20]), Timed { t: Time::default() }))
                    .into_iter();
                let row = Referrer {
                    c: if has(0) {
                        "A".repeat(32)
                    } else {
                        String::new()
                    },
                    n: if has(1) { 127 } else { 0 },
                    s: if tree {
                        L1Map::Large(entries.collect())
                    } else {
                        L1Map::Small(entries.collect())
                    },
                    b: if has(3) { 128 } else { 0 },
                    n_per_bucket: if has(4) { u64::MAX } else { 0 },
                };
                for named in [false, true] {
                    let mut expected =
                        vec![if named { 0x80 } else { 0x90 } + mask.count_ones() as u8];
                    for (i, key) in ["c", "n", "s", "b", "n_per_bucket"].into_iter().enumerate() {
                        if !has(i as u8) {
                            continue;
                        }
                        if named {
                            expected.push(0xa0 + key.len() as u8);
                            expected.extend(key.as_bytes())
                        }
                        match i {
                            0 => {
                                expected.extend([0xd9, 32]);
                                expected.extend([b'A'; 32])
                            }
                            1 => expected.push(127),
                            2 => {
                                expected.extend([0x91, 0x92, 0xd9, 42, b'0', b'x']);
                                expected.extend(b"0b".repeat(20));
                                expected.push(if named { 0x80 } else { 0x90 });
                            }
                            3 => expected.extend([0xcc, 128]),
                            _ => {
                                expected.push(0xcf);
                                expected.extend([0xff; 8])
                            }
                        }
                    }
                    let mut buf = Vec::new();
                    let mut a = rmp_serde::Serializer::new(Vec::new());
                    let mut b = rmp_serde::Serializer::new(&mut buf);
                    let owned = if named {
                        let mut a = a.with_struct_map();
                        row.serialize(&mut a).unwrap();
                        row.serialize(&mut b.with_struct_map()).unwrap();
                        a.into_inner()
                    } else {
                        row.serialize(&mut a).unwrap();
                        row.serialize(&mut b).unwrap();
                        a.into_inner()
                    };
                    assert_eq!(owned, expected);
                    assert_eq!(buf, expected);
                }
            }
        }
    }
}
