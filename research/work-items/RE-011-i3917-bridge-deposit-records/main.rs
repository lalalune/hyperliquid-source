use chrono::NaiveDateTime;
use serde::Serialize;
use std::hint::black_box;
use votes::Address;

struct Time(NaiveDateTime);
#[inline(never)]
fn serialize_time<S: serde::Serializer>(
    ser: S,
    name: &'static str,
    date: &NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    ser.serialize_newtype_struct(name, date)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        serialize_time(ser, "Time", &self.0)
    }
}
struct NamedTime(&'static str, NaiveDateTime);
impl Serialize for NamedTime {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        serialize_time(ser, self.0, &self.1)
    }
}
#[derive(Serialize)]
struct FinishedDeposit {
    u: Address,
    s: u64,
    t: Time,
}
fn zero(v: &u64) -> bool {
    *v == 0
}
#[derive(Serialize)]
struct DepositVoteStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    ms: Option<Time>,
    #[serde(skip_serializing_if = "zero")]
    nv: u64,
    #[serde(skip_serializing_if = "zero")]
    ne: u64,
}
fn encode<T: Serialize>(values: Vec<T>) {
    black_box(rmp_serde::to_vec_named(&values).unwrap());
}
fn main() {
    encode(vec![black_box(NamedTime("Time", NaiveDateTime::default()))]);
    encode(vec![black_box(FinishedDeposit {
        u: Address([1; 20]),
        s: 1,
        t: Time(NaiveDateTime::default()),
    })]);
    encode(vec![black_box(DepositVoteStats {
        ms: None,
        nv: 3,
        ne: 0,
    })]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn time() -> Time {
        Time("2025-01-02T03:04:05".parse().unwrap())
    }

    fn check(value: &impl Serialize, named: bool, expected: &[u8]) {
        let mut writer = rmp_serde::Serializer::new(Vec::new());
        if named {
            let mut writer = writer.with_struct_map();
            value.serialize(&mut writer).unwrap();
            assert_eq!(writer.into_inner(), expected);
            assert_eq!(rmp_serde::to_vec_named(value).unwrap(), expected);
        } else {
            value.serialize(&mut writer).unwrap();
            assert_eq!(writer.into_inner(), expected);
            assert_eq!(rmp_serde::to_vec(value).unwrap(), expected);
        }
    }

    #[test]
    fn deposit_layout_and_keys() {
        assert_eq!(
            (
                offset_of!(FinishedDeposit, u),
                offset_of!(FinishedDeposit, s),
                offset_of!(FinishedDeposit, t),
                size_of::<FinishedDeposit>()
            ),
            (20, 0, 8, 40)
        );
        let deposit = FinishedDeposit {
            u: Address([0xab; 20]),
            s: 128,
            t: time(),
        };
        check(&deposit,true,b"\x83\xa1u\xd9\x2a0xabababababababababababababababababababab\xa1s\xcc\x80\xa1t\xb32025-01-02T03:04:05");
        check(&deposit,false,b"\x93\xd9\x2a0xabababababababababababababababababababab\xcc\x80\xb32025-01-02T03:04:05");
    }

    #[test]
    fn stats_omit_only_absent_time_and_zero_counters() {
        assert_eq!(
            (
                offset_of!(DepositVoteStats, ms),
                offset_of!(DepositVoteStats, nv),
                offset_of!(DepositVoteStats, ne),
                size_of::<DepositVoteStats>()
            ),
            (16, 0, 8, 32)
        );
        for bits in 0u8..8 {
            let stats = DepositVoteStats {
                ms: (bits & 1 != 0).then(time),
                nv: if bits & 2 != 0 { 127 } else { 0 },
                ne: if bits & 4 != 0 { u64::MAX } else { 0 },
            };
            for named in [false, true] {
                let mut expected = vec![if named { 0x80 } else { 0x90 } | bits.count_ones() as u8];
                for (bit, key, data) in [
                    (1, b"ms", &b"\xb32025-01-02T03:04:05"[..]),
                    (2, b"nv", b"\x7f"),
                    (4, b"ne", b"\xcf\xff\xff\xff\xff\xff\xff\xff\xff"),
                ] {
                    if bits & bit == 0 {
                        continue;
                    }
                    if named {
                        expected.push(0xa2);
                        expected.extend(key);
                    }
                    expected.extend(data);
                }
                check(&stats, named, &expected);
            }
        }
    }
}
