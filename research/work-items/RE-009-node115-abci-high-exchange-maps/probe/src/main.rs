#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Address([u8; 20]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = [b'0'; 42];
        out[1] = b'x';
        for (pair, &b) in out[2..].chunks_exact_mut(2).zip(&self.0) {
            pair[0] = b"0123456789abcdef"[usize::from(b >> 4)];
            pair[1] = b"0123456789abcdef"[usize::from(b & 15)];
        }
        s.serialize_str(std::str::from_utf8(&out).unwrap())
    }
}
struct Rows<T>(base_l1map::L1Map<Address, T>);
impl<T: Serialize> Serialize for Rows<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}
#[inline(never)]
fn fractions<S: SerializeStruct>(s: &mut S, rows: &Rows<f64>) -> Result<(), S::Error> {
    s.serialize_field("extra_destination_fractions", rows)
}
#[inline(never)]
fn uts<S: SerializeStruct>(s: &mut S, rows: &Rows<u64>) -> Result<(), S::Error> {
    s.serialize_field("uts", rows)
}
#[derive(Serialize)]
struct ScheduledCancel {
    #[serde(skip_serializing_if = "Option::is_none")]
    t: Option<chrono::NaiveDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    n: Option<std::num::NonZeroU64>,
}

#[inline(never)]
fn scheduled<S: SerializeStruct>(s: &mut S, rows: &Rows<ScheduledCancel>) -> Result<(), S::Error> {
    s.serialize_field("user_to_scheduled_cancel", rows)
}
struct Fields(Rows<f64>, Rows<u64>, Rows<ScheduledCancel>);
impl Serialize for Fields {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut state = s.serialize_struct("Fields", 3)?;
        fractions(&mut state, &self.0)?;
        uts(&mut state, &self.1)?;
        scheduled(&mut state, &self.2)?;
        state.end()
    }
}
fn main() {
    black_box(rmp_serde::to_vec_named::<Fields> as fn(&Fields) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use base_l1map::L1Map;

    #[test]
    fn one_pair_of_each_type() {
        let address = || Address([0xab; 20]);
        let fields = Fields(
            Rows(L1Map::Small([(address(), 0.125)].into())),
            Rows(L1Map::Small([(address(), u64::MAX)].into())),
            Rows(L1Map::Small(Default::default())),
        );
        let mut bytes = vec![0x83, 0xbb];
        bytes.extend(b"extra_destination_fractions");
        let pair = b"\x91\x92\xd9\x2a0xabababababababababababababababababababab";
        bytes.extend(pair);
        bytes.push(0xcb);
        bytes.extend(0.125_f64.to_be_bytes());
        bytes.extend(b"\xa3uts");
        bytes.extend(pair);
        bytes.push(0xcf);
        bytes.extend(u64::MAX.to_be_bytes());
        bytes.extend(b"\xb8user_to_scheduled_cancel\x90");
        assert_eq!(rmp_serde::to_vec_named(&fields).unwrap(), bytes);
    }

    #[test]
    fn compact_empty_rows() {
        let fields = Fields(
            Rows(L1Map::Small(Default::default())),
            Rows(L1Map::Large(Default::default())),
            Rows(L1Map::Small(Default::default())),
        );
        assert_eq!(
            rmp_serde::to_vec(&fields).unwrap(),
            [0x93, 0x90, 0x90, 0x90]
        );
    }

    #[test]
    fn omit_missing_cancel_fields() {
        for has_time in [false, true] {
            for has_count in [false, true] {
                let row = ScheduledCancel {
                    t: has_time.then_some(chrono::DateTime::UNIX_EPOCH.naive_utc()),
                    n: std::num::NonZeroU64::new(u64::from(has_count)),
                };
                let mut expected = vec![0x80 + u8::from(has_time) + u8::from(has_count)];
                if has_time {
                    expected.extend(b"\xa1t\xb31970-01-01T00:00:00");
                }
                if has_count {
                    expected.extend(b"\xa1n\x01");
                }
                assert_eq!(rmp_serde::to_vec_named(&row).unwrap(), expected);
            }
        }
    }
}
