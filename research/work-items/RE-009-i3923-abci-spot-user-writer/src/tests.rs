use super::*;
use std::io::{self, Write};
use std::mem::{offset_of, size_of};

#[test]
fn offsets_and_row_strides() {
    assert_eq!(size_of::<SpotUserState>(), 0x50);
    assert_eq!(offset_of!(SpotUserState, balances), 0);
    assert_eq!(offset_of!(SpotUserState, daily), 0x20);
    assert_eq!(offset_of!(SpotUserState, volume), 0x40);
    assert_eq!(offset_of!(Volume, r), 8);
    assert_eq!(size_of::<(u64, Balance)>(), 0x20);
    assert_eq!(size_of::<(NaiveDate, Daily)>(), 0x18);
    assert_eq!(size_of::<Rows<u64, Balance>>(), 0x48);
    assert_eq!(size_of::<Rows<NaiveDate, Daily>>(), 0x48);
    assert_eq!(size_of::<Result<(), rmp_serde::encode::Error>>(), 0x18);
}

fn rows<K: Ord, V>(tree: bool, pairs: impl IntoIterator<Item = (K, V)>) -> Map<K, V> {
    if tree {
        Map::Tree(pairs.into_iter().collect())
    } else {
        Map::Ring(pairs.into_iter().collect())
    }
}

fn sample(mask: u8, tree: bool) -> SpotUserState {
    let balance = (
        256,
        Balance {
            t: 127,
            h: 0,
            e: 128,
        },
    );
    let daily = (
        NaiveDate::from_ymd_opt(2024, 2, 29).unwrap(),
        Daily { a: 0, c: 65536 },
    );
    SpotUserState {
        balances: rows(tree, (mask & 1 != 0).then_some(balance)),
        daily: History(rows(tree, (mask & 2 != 0).then_some(daily))),
        volume: Volume {
            s: if mask & 4 != 0 { u64::MAX } else { 0 },
            r: 0,
        },
    }
}

// Fixed MessagePack markers from the b/D/S, t/h/e, a/c and s/r write paths.
// Each present map field is a sequence of two-element rows even in named mode.
fn expected(mask: u8, named: bool) -> Vec<u8> {
    let mut wire = vec![(if named { 0x80 } else { 0x90 }) | (mask.count_ones() as u8)];
    if mask & 1 != 0 {
        if named {
            wire.extend(b"\xa1b");
        }
        wire.extend([0x91, 0x92, 0xcd, 1, 0]);
        if named {
            wire.extend(b"\x82\xa1t\x7f\xa1e\xcc\x80");
        } else {
            wire.extend([0x92, 127, 0xcc, 128]);
        }
    }
    if mask & 2 != 0 {
        if named {
            wire.extend(b"\xa1D");
        }
        wire.extend(b"\x91\x92\xaa2024-02-29");
        if named {
            wire.extend(b"\x81\xa1c");
        } else {
            wire.push(0x91);
        }
        wire.extend([0xce, 0, 1, 0, 0]);
    }
    if mask & 4 != 0 {
        if named {
            wire.extend(b"\xa1S\x81\xa1s");
        } else {
            wire.push(0x91);
        }
        wire.push(0xcf);
        wire.extend([0xff; 8]);
    }
    wire
}

fn check(value: &SpotUserState, named: &[u8], positional: &[u8]) {
    for cap in [0, 1, 2, 3, 15, 16, 31, 32, 63] {
        let mut map = Writer::new(Vec::with_capacity(cap)).with_struct_map();
        value.serialize(&mut map).unwrap();
        assert_eq!(map.into_inner(), named);
        let mut array = Writer::new(Vec::with_capacity(cap));
        value.serialize(&mut array).unwrap();
        assert_eq!(array.into_inner(), positional);
    }
}

#[test]
fn all_presence_combinations() {
    for mask in 0..8 {
        for tree in [false, true] {
            check(
                &sample(mask, tree),
                &expected(mask, true),
                &expected(mask, false),
            );
        }
    }
}

#[test]
fn raw_volume_alone_and_nonempty_zero_row() {
    let value = SpotUserState {
        balances: rows(true, [(0, Balance::default())]),
        volume: Volume { s: 0, r: 1 },
        ..Default::default()
    };
    check(
        &value,
        b"\x82\xa1b\x91\x92\0\x80\xa1S\x81\xa1r\x01",
        b"\x92\x91\x92\0\x90\x91\x01",
    );
}

// Deliberately straddle the ring's physical end while preserving logical order.
fn wrap<K, V>(pairs: Vec<(K, V)>) -> Map<K, V> {
    let mut r = VecDeque::with_capacity(pairs.len());
    let mut pairs = pairs;
    let last = pairs.pop().unwrap();
    r.push_back(last);
    r.extend(pairs);
    let last = r.pop_front().unwrap();
    r.push_back(last);
    assert!(!r.as_slices().1.is_empty());
    Map::Ring(r)
}

#[test]
fn wrapped_rows_and_length_transition() {
    for n in [2, 15, 16] {
        let mut named = b"\x82\xa1b".to_vec();
        let mut positional = vec![0x92];
        let length = if n == 16 {
            vec![0xdc, 0, 16]
        } else {
            vec![0x90 + n]
        };
        for field in 0..2 {
            if field == 1 {
                named.extend(b"\xa1D");
            }
            for out in [&mut named, &mut positional] {
                out.extend_from_slice(&length);
                for i in 1..=n {
                    out.push(0x92);
                    if field == 0 {
                        out.push(i);
                    } else {
                        out.push(0xaa);
                        out.extend(format!("2024-03-{i:02}").as_bytes());
                    }
                    // Add the sparse value after the pair key.
                    if out[0] == 0x82 {
                        out.extend([0x81, 0xa1, if field == 0 { b'h' } else { b'a' }, i]);
                    } else {
                        out.extend([0x91, i]);
                    }
                }
            }
        }
        for tree in [false, true] {
            let balances: Vec<_> = (1..=n)
                .map(|i| {
                    (
                        u64::from(i),
                        Balance {
                            h: u64::from(i),
                            ..Default::default()
                        },
                    )
                })
                .collect();
            let days: Vec<_> = (1..=n)
                .map(|i| {
                    (
                        NaiveDate::from_ymd_opt(2024, 3, i.into()).unwrap(),
                        Daily {
                            a: u64::from(i),
                            c: 0,
                        },
                    )
                })
                .collect();
            let value = SpotUserState {
                balances: if tree {
                    rows(true, balances)
                } else {
                    wrap(balances)
                },
                daily: History(if tree { rows(true, days) } else { wrap(days) }),
                ..Default::default()
            };
            check(&value, &named, &positional);
        }
    }
}

struct StopAt(usize, Vec<u8>);
impl Write for StopAt {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let count = src.len().min(self.0 - self.1.len());
        if count == 0 && !src.is_empty() {
            return Err(io::Error::other("fixture limit"));
        }
        self.1.extend_from_slice(&src[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// An additional fallible writer exercises error propagation in the Rust model.
// The selected object itself uses the Vec<u8> specialization.
#[test]
fn write_failures_propagate_at_every_prefix() {
    let user = sample(7, false);
    for named in [false, true] {
        let wire = expected(7, named);
        for i in 0..wire.len() {
            let mut writer = StopAt(i, Vec::new());
            let result = if named {
                user.serialize(&mut rmp_serde::Serializer::new(&mut writer).with_struct_map())
            } else {
                user.serialize(&mut rmp_serde::Serializer::new(&mut writer))
            };
            assert!(result.is_err());
            assert_eq!(writer.1, &wire[..i]);
        }
    }
}
