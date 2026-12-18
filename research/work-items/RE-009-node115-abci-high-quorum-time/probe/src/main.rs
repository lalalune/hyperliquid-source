#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Time(NaiveDateTime);

#[inline(never)]
fn serialize_stamp<S: Serializer>(
    s: S,
    name: &'static str,
    stamp: &NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, stamp)
}

impl Serialize for Time {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_stamp(s, "Time", &self.0)
    }
}

#[derive(Serialize)]
struct HeightTime {
    t: Time,
}

struct History(base_l1map::L1Map<u64, HeightTime>);

impl Serialize for History {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

fn main() {
    // Keep the generic newtype boundary for both Vec and the fallible writer.
    black_box(serialize_stamp::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    black_box(rmp_serde::to_vec_named::<Time> as fn(&Time) -> _);
    black_box(rmp_serde::to_vec_named::<History> as fn(&History) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use base_l1map::L1Map;

    fn epoch() -> HeightTime {
        HeightTime {
            t: Time(chrono::DateTime::UNIX_EPOCH.naive_utc()),
        }
    }

    #[test]
    fn both_storage_modes_emit_pairs_in_order() {
        let small = History(L1Map::Small([(0, epoch()), (u64::MAX, epoch())].into()));
        let large = History(L1Map::Large([(u64::MAX, epoch()), (0, epoch())].into()));
        for value in [small, large] {
            for named in [false, true] {
                let mut expected = vec![0x92];
                for height in [0, u64::MAX] {
                    expected.push(0x92);
                    rmp::encode::write_uint(&mut expected, height).unwrap();
                    if named {
                        expected.extend([0x81, 0xa1, b't']);
                    } else {
                        expected.push(0x91);
                    }
                    expected.extend(b"\xb31970-01-01T00:00:00");
                }
                let actual = if named {
                    rmp_serde::to_vec_named(&value)
                } else {
                    rmp_serde::to_vec(&value)
                };
                assert_eq!(actual.unwrap(), expected);
            }
        }
    }

    #[test]
    fn no_rows_is_an_empty_array() {
        let empty = History(L1Map::Small(Default::default()));
        assert_eq!(rmp_serde::to_vec_named(&empty).unwrap(), [0x90]);
    }
}
