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
        serializer.serialize_str(rmp_agent_tracker_util::to_hex_raw(slice, bytes, false))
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

pub mod xt {
    use super::*;
    use indexmap::IndexMap;
    #[derive(Serialize)]
    #[repr(transparent)]
    pub struct User(pub H160);
    #[derive(Serialize)]
    pub struct AgentTracker {
        #[serde(with = "indexmap::map::serde_seq")]
        pub user_to_extra_agents: IndexMap<User, Vec<ExtraAgent>>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub agent_to_user: IndexMap<User, User>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub address_to_nonce_set: IndexMap<User, Vec<u64>>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub user_to_pending_agent_removals: IndexMap<User, std::collections::BTreeSet<(H160, Time)>>,
    }
    #[inline(never)]
    pub fn save(t: &AgentTracker) -> Option<Vec<u8>> {
        rmp_serde::to_vec_named(t).ok()
    }
    pub struct DynTime(pub &'static str);
    impl Serialize for DynTime {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            super::serialize_newtype_struct(s, self.0, &NaiveDateTime::MIN)
        }
    }
    #[inline(never)]
    pub fn pending_count(t: &AgentTracker) -> usize {
        let mut n = 0;
        for set in t.user_to_pending_agent_removals.values() {
            let mut rows = set.iter();
            while let Some((_, time)) = rows.next() {
                n += usize::from(time.0 > NaiveDateTime::MIN);
            }
        }
        n
    }
    #[inline(never)]
    pub fn anchors() {
        black_box(rmp_serde::to_vec_named(&black_box(vec![(black_box(7u64), Time(NaiveDateTime::MIN))])).ok());
        black_box(pending_count as fn(&AgentTracker) -> usize);
        let mut se3 = rmp_serde::Serializer::new(Vec::new());
        black_box((black_box(7u64), Time(NaiveDateTime::MIN)).serialize(&mut se3).ok());
        black_box(se3.into_inner());
        let v: Vec<u8> = Vec::new();
        black_box(rmp_serde::to_vec_named(&DynTime(black_box("Time"))).ok());
        let mut se2 = rmp_serde::Serializer::new(Vec::new());
        black_box(super::serialize_newtype_struct(&mut se2, black_box("Time"), &NaiveDateTime::MIN).ok());
        black_box(se2.into_inner());
        black_box(v);
    }
    #[inline(never)]
    pub fn save_owned(t: &AgentTracker) -> Option<Vec<u8>> {
        let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
        t.serialize(&mut se).ok()?;
        Some(se.into_inner())
    }
    #[inline(never)]
    pub fn save_file(t: &AgentTracker, f: std::fs::File) -> Option<()> {
        let mut se = rmp_serde::Serializer::new(std::io::BufWriter::new(f)).with_struct_map();
        t.serialize(&mut se).ok()
    }
}


#[derive(Serialize)]
pub struct NonceSet(pub std::collections::VecDeque<u64>);

pub mod xt5 {
    use super::*;
    use super::xt::User;
    use indexmap::IndexMap;
    #[derive(Serialize)]
    pub struct AgentTracker {
        #[serde(with = "indexmap::map::serde_seq")]
        pub user_to_main_agent: IndexMap<User, MainAgent>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub user_to_extra_agents: IndexMap<User, Vec<ExtraAgent>>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub agent_to_user: IndexMap<H160, User>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub address_to_nonce_set: IndexMap<User, NonceSet>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub user_to_pending_agent_removals: IndexMap<User, std::collections::BTreeSet<(H160, Time)>>,
        #[serde(with = "indexmap::map::serde_seq")]
        pub zz: IndexMap<User, H160>,
    }
    #[inline(never)]
    pub fn save(t: &AgentTracker) -> Option<Vec<u8>> {
        rmp_serde::to_vec_named(t).ok()
    }
}

#[derive(Serialize)]
pub struct MainAgent {
    #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Time>,
    #[serde(rename = "a")]
    pub address: H160,
}

pub mod flat {
    use super::*;
    #[derive(Serialize)]
    pub struct Inner { pub a: u64, pub b: bool }
    #[derive(Serialize)]
    pub struct Mid { pub z: u64, #[serde(flatten)] pub inner: Inner }
    #[derive(Serialize)]
    pub struct Outer { pub x: u64, #[serde(flatten)] pub inner: Inner, pub y: Mid }
    #[inline(never)]
    pub fn save(v: &Outer) -> Option<Vec<u8>> { rmp_serde::to_vec_named(v).ok() }
}

pub fn anchor_all() {
    black_box(flat::save as fn(&flat::Outer) -> Option<Vec<u8>>);
    black_box(xt5::save as fn(&xt5::AgentTracker) -> Option<Vec<u8>>);
    black_box(xt::save as fn(&xt::AgentTracker) -> Option<Vec<u8>>);
    xt::anchors();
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
