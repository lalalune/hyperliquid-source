#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
struct Duration(f64);
#[derive(Serialize)]
struct Notional(u64);
#[derive(Serialize)]
struct Ema {
    num: f64,
    denom: f64,
    decay_duration: Duration,
    last_sample_time: Option<chrono::NaiveDateTime>,
    n_samples: u64,
}

struct Average(Ema);
impl Serialize for Average {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
#[derive(Serialize)]
struct Reserve {
    spot: Notional,
    order_ntl: Notional,
    max_px: f64,
    ema: Average,
}

struct Accumulators(base_l1map::L1Map<u64, Reserve>);
impl Serialize for Accumulators {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}

fn main() {
    black_box(Average::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    black_box(rmp_serde::to_vec_named::<Reserve> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Average> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Accumulators> as fn(&_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use base_l1map::L1Map;

    fn row(present: bool) -> Reserve {
        Reserve {
            spot: Notional(127),
            order_ntl: Notional(128),
            max_px: -0.0,
            ema: Average(Ema {
                num: 1.,
                denom: 2.,
                decay_duration: Duration(3.),
                last_sample_time: present.then_some(chrono::DateTime::UNIX_EPOCH.naive_utc()),
                n_samples: u64::MAX,
            }),
        }
    }

    #[test]
    fn sequence_and_timestamp() {
        for present in [false, true] {
            let mut expected = b"\x91\x92\x01\x94\x7f\xcc\x80".to_vec();
            for x in [-0.0_f64, 1., 2., 3.] {
                if x == 1. {
                    expected.push(0x95);
                }
                expected.push(0xcb);
                expected.extend(x.to_be_bytes());
            }
            if present {
                expected.extend(b"\xb31970-01-01T00:00:00");
            } else {
                expected.push(0xc0);
            }
            expected.push(0xcf);
            expected.extend([0xff; 8]);
            for map in [
                L1Map::Large([(1, row(present))].into()),
                L1Map::Small([(1, row(present))].into()),
            ] {
                assert_eq!(rmp_serde::to_vec(&Accumulators(map)).unwrap(), expected);
            }
        }
    }

    #[test]
    fn named_fields() {
        let wire = rmp_serde::to_vec_named(&row(false)).unwrap();
        assert_eq!(wire[0], 0x84);
        let mut tail = &wire[1..];
        for key in [
            "spot",
            "order_ntl",
            "max_px",
            "ema",
            "num",
            "denom",
            "decay_duration",
            "last_sample_time",
            "n_samples",
        ] {
            let i = tail
                .windows(key.len())
                .position(|slice| slice == key.as_bytes())
                .unwrap();
            assert_eq!(tail[i - 1], 0xa0 + key.len() as u8);
            tail = &tail[i + key.len()..];
            if key == "ema" {
                assert_eq!(tail[0], 0x85);
            }
        }
    }
}
