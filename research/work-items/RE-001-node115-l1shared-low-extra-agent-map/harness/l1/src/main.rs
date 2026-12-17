#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;

/// 20-byte address with the impl-serde `impl_fixed_hash_serde!` Serialize shape (0x-prefixed lowercase hex string).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct H160(pub [u8; 20]);

impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        serialize_raw(&mut slice, &self.0, serializer)
    }
}

pub fn serialize_raw<S: Serializer>(
    slice: &mut [u8],
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        serializer.serialize_str("0x")
    } else {
        serializer.serialize_str(hl_l1s_maser_util::to_hex_raw(slice, bytes, false))
    }
}

pub mod agent_tracker {
    use super::*;

    use super::Time;

    #[derive(Serialize)]
    pub struct ExtraAgent {
        #[serde(rename = "n", skip_serializing_if = "String::is_empty")]
        pub name: String,
        #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
        pub valid_until: Option<Time>,
        #[serde(rename = "a")]
        pub address: H160,
    }
}
pub use agent_tracker::*;

pub fn anchor_all() {
    let a: ExtraAgent = ExtraAgent {
        name: black_box(String::new()),
        valid_until: black_box(None),
        address: black_box(H160::default()),
    };
    black_box(rmp_serde::to_vec_named(&a).ok());
    let mut buf = Vec::new();
    black_box(rmp_serde::encode::write_named(&mut buf, &a).ok());
    black_box(buf);
    let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(a.serialize(&mut se).ok());
    black_box(serialize_newtype_struct(&mut se, black_box("Time"), &NaiveDateTime::MIN).ok());
    black_box(se.into_inner());
    let t = black_box(Time(NaiveDateTime::MIN));
    let mut b2 = Vec::new();
    black_box(rmp_serde::encode::write_named(&mut b2, &t).ok());
    black_box(rmp_serde::encode::write_named(&mut b2, &(t, t)).ok());
    black_box(rmp_serde::encode::write_named(&mut b2, &vec![t; 3]).ok());
    black_box(b2);
}

#[derive(Clone, Copy)]
pub struct Time(pub NaiveDateTime);

#[inline(never)]
fn serialize_newtype_struct<S: Serializer>(
    s: S,
    name: &'static str,
    time: &NaiveDateTime,
) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, time)
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_newtype_struct(serializer, "Time", &self.0)
    }
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    anchor_all()
}

#[test]
fn map_keys_and_omissions() {
    for name in ["", "hi"] {
        for timed in [false, true] {
            let time = chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
                .unwrap()
                .and_hms_opt(1, 2, 3)
                .unwrap();
            let agent = ExtraAgent {
                name: name.into(),
                valid_until: timed.then_some(Time(time)),
                address: H160([0x0b; 20]),
            };
            let mut ser = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
            agent.serialize(&mut ser).unwrap();
            let mut expected = vec![0x81 + u8::from(timed) + u8::from(!name.is_empty())];
            if !name.is_empty() {
                expected.extend_from_slice(b"\xa1n\xa2hi");
            }
            if timed {
                expected.extend_from_slice(b"\xa1v\xb32024-02-29T01:02:03");
            }
            expected.extend_from_slice(b"\xa1a\xd9\x2a0x");
            expected.extend_from_slice("0b".repeat(20).as_bytes());
            assert_eq!(ser.into_inner(), expected);
        }
    }
}
