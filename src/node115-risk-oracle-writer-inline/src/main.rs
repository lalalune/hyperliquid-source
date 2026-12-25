#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1;
use chrono::NaiveDateTime as Time;
use l1::L1Map as Map;
#[derive(Serialize)]
struct ErrDurGuard {
    err_duration: f64,
    first_err_time: Option<Time>,
    last_err_time: Option<Time>,
}
#[derive(Serialize)]
struct Ema {
    num: f64,
    denom: f64,
    decay_duration: f64,
    last_sample_time: Option<Time>,
    n_samples: usize,
}
#[derive(Serialize)]
struct PxEmaTracker(Ema);
#[derive(Serialize)]
struct Px(u64);
#[derive(Serialize)]
struct Spot(usize);
#[derive(Serialize)]
struct OraclePx {
    u: Time,
    p: Px,
    d: Px,
}
#[derive(Serialize)]
struct ReferenceOracle {
    ktm: Map<[u64; 2], [u64; 7]>,
    utl: Map<[u8; 20], Time>,
    roc: ReferenceOracleConfigs,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pxdg: Map<[u64; 2], ErrDurGuard>,
}
#[derive(Serialize)]
struct ReferenceOracleConfigs {
    d: [u64; 3],
    kto: Map<[u64; 2], [u64; 3]>,
}
struct Ror(ReferenceOracle);
impl Serialize for Ror {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
struct MidToSpotOracleEmaTracker {
    e: Map<u64, Ema>,
    g: ErrDurGuard,
}
mod nested {
    use super::*;
    #[inline(never)]
    pub fn begin<S: Serializer>(
        s: S,
        k: &'static str,
        n: usize,
    ) -> Result<S::SerializeStruct, S::Error> {
        s.serialize_struct(k, n)
    }
}
use nested::begin;
impl Serialize for MidToSpotOracleEmaTracker {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut v = begin(s, "MidToSpotOracleEmaTracker", 2)?;
        v.serialize_field("e", &self.e)?;
        v.serialize_field("g", &self.g)?;
        v.end()
    }
}
pub struct Oracle {
    pxs2: Vec<[OraclePx; 3]>,
    err_dur_guard: ErrDurGuard,
    ror: Ror,
    msoe: MidToSpotOracleEmaTracker,
    lmpe: Map<u64, PxEmaTracker>,
    psro: Map<u64, Spot>,
    pmpo: Map<u64, Px>,
    pmep: Map<u64, Px>,
    mpcg: Map<[u64; 2], ErrDurGuard>,
}
#[inline(never)]
fn field<M: SerializeStruct, T: Serialize>(
    s: &mut M,
    key: &'static str,
    value: &T,
) -> Result<(), M::Error> {
    s.serialize_field(key, value)
}
impl Serialize for Oracle {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut v = s.serialize_struct("Oracle", 9)?;
        v.serialize_field("pxs2", &self.pxs2)?;
        v.serialize_field("err_dur_guard", &self.err_dur_guard)?;
        v.serialize_field("ror", &self.ror)?;
        v.serialize_field("msoe", &self.msoe)?;
        v.serialize_field("lmpe", &self.lmpe)?;
        field(&mut v, "psro", &self.psro)?;
        field(&mut v, "pmpo", &self.pmpo)?;
        field(&mut v, "pmep", &self.pmep)?;
        field(&mut v, "mpcg", &self.mpcg)?;
        v.end()
    }
}
type Sink<'a> = &'a mut rmp_serde::Serializer<&'a mut Vec<u8>>;
fn main() {
    keep(rmp_serde::to_vec_named::<Dynamic> as *const ());
    keep(Dynamic::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    keep(rmp_serde::to_vec_named::<Oracle> as *const ());
    keep(Oracle::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    keep(begin::<Sink> as *const ());
    keep(begin::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
}
struct Dynamic(&'static str, usize);
impl Serialize for Dynamic {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        keep(begin::<S> as *const ());
        begin(s, self.0, self.1)?.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(pxdg: Map<[u64; 2], ErrDurGuard>) -> Ror {
        Ror(ReferenceOracle {
            ktm: Map::Small(Default::default()),
            utl: Map::Small(Default::default()),
            roc: ReferenceOracleConfigs {
                d: [0; 3],
                kto: Map::Small(Default::default()),
            },
            pxdg,
        })
    }

    #[test]
    fn reference_guard_count_and_payload() {
        for tree in [false, true] {
            let mut guards = if tree {
                Map::Large(Default::default())
            } else {
                Map::Small(std::collections::VecDeque::with_capacity(4))
            };
            let mut empty = Vec::new();
            for count in 0..=2 {
                let row = reference(guards);
                for named in [false, true] {
                    let borrowed = if named {
                        rmp_serde::to_vec_named(&row).unwrap()
                    } else {
                        rmp_serde::to_vec(&row).unwrap()
                    };
                    let mut sink = rmp_serde::Serializer::new(Vec::new());
                    let owned = if named {
                        let mut sink = sink.with_struct_map();
                        row.serialize(&mut sink).unwrap();
                        sink.into_inner()
                    } else {
                        row.serialize(&mut sink).unwrap();
                        sink.into_inner()
                    };
                    assert_eq!(owned, borrowed);
                    let header = if named { 0x83 } else { 0x93 };
                    if count == 0 {
                        assert_eq!(owned[0], header);
                        assert!(!owned.windows(4).any(|w| w == b"pxdg"));
                        empty.push(owned);
                    } else {
                        let mut expected = empty[named as usize].clone();
                        expected[0] = header + 1;
                        if named {
                            expected.extend_from_slice(b"\xa4pxdg");
                        }
                        expected.extend(if named {
                            rmp_serde::to_vec_named(&row.0.pxdg).unwrap()
                        } else {
                            rmp_serde::to_vec(&row.0.pxdg).unwrap()
                        });
                        assert_eq!(owned, expected);
                    }
                }
                guards = row.0.pxdg;
                let key = [count, 0];
                let guard = ErrDurGuard {
                    err_duration: 1.0,
                    first_err_time: None,
                    last_err_time: None,
                };
                match &mut guards {
                    Map::Small(d) => d.push_back((key, guard)),
                    Map::Large(m) => {
                        m.insert(key, guard);
                    }
                }
            }
        }
    }
}
