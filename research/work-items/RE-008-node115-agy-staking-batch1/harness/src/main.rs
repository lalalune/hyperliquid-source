//! Clean-room Rust reconstruction of two open node #115 staking MessagePack writers:
//! - 0x3c322c0..0x3c32753 (1,171 B): Proposal::serialize for owned Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>
//! - 0x25d9810..0x25d9cf0 (1,248 B): StakingLink::serialize for owned Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>
mod l1_map;
use l1_map::L1Map;
use rmp_serde::{encode::Error, Serializer};
use serde::{Serialize, Serializer as SerTrait};
use std::fmt;
use std::hint::black_box;
use std::num::NonZeroI32;

#[cfg(not(test))]
mod alloc_shim {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    #[inline(always)]
    fn jflags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let f = jflags(layout);
            if f == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), f) }
            }
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(ptr, layout.size(), jflags(layout)) }
        }
    }
    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    #[inline(never)]
    fn serialize<S: SerTrait>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 42];
        s.serialize_str(hex_writer::to_hex_raw(&mut text, &self.0, false))
    }
}

#[inline(never)]
fn send_addr<S: SerTrait>(s: S, name: &'static str, v: &H160) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, v)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub H160);
impl Serialize for Address {
    #[inline]
    fn serialize<S: SerTrait>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_addr(s, "Address", &self.0)
    }
}

#[derive(Serialize)]
pub struct Wei(pub u64);

pub struct NaiveDateTime {
    pub date: NonZeroI32,
    pub secs: u32,
    pub frac: u32,
}
impl fmt::Display for NaiveDateTime {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {}.{}", self.date, self.secs, self.frac)
    }
}
impl Serialize for NaiveDateTime {
    fn serialize<S: SerTrait>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[inline(never)]
fn send_time<S: SerTrait>(s: S, name: &'static str, t: &NaiveDateTime) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, t)
}

pub struct Time(pub NaiveDateTime);
impl Serialize for Time {
    fn serialize<S: SerTrait>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, "Time", &self.0)
    }
}

struct Dynamic(&'static str, NaiveDateTime);
impl Serialize for Dynamic {
    fn serialize<S: SerTrait>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, self.0, &self.1)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}

#[derive(Serialize)]
pub struct Vote {
    pub choice: VoteChoice,
    pub weight: Wei,
}

#[derive(Serialize)]
pub struct Proposal {
    pub title: String,
    pub description: String,
    pub end: Time,
    pub votes: L1Map<Address, Vote>,
    pub proposer: H160,
    pub quorum: Wei,
    pub category: ProposalCategory,
}

#[derive(Serialize)]
pub enum StakingLink {
    Requested { staking_user: Address },
    TradingUser { staking_user: Address },
    StakingUser { trading_user: Address },
}

#[derive(Serialize)]
pub struct Uses<T> {
    pub a: T,
    pub b: T,
    pub c: T,
    pub d: T,
    pub e: Vec<T>,
}

pub struct OtherAddr(pub H160);
impl Serialize for OtherAddr {
    fn serialize<S: SerTrait>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_addr(s, "OtherAddr", &self.0)
    }
}

#[derive(Serialize)]
pub struct Others {
    pub a: Address,
    pub a2: OtherAddr,
    pub b: Wei,
    pub d: Time,
}

#[inline(never)]
pub fn ser_owned<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let mut serializer = Serializer::new(Vec::new()).with_struct_map();
    value.serialize(&mut serializer)?;
    Ok(serializer.into_inner())
}

#[inline(never)]
pub fn ser_named<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    rmp_serde::to_vec_named(value)
}

fn main() {
    black_box(ser_owned::<Uses<Proposal>> as fn(&_) -> _);
    black_box(ser_owned::<Uses<StakingLink>> as fn(&_) -> _);
    black_box(ser_owned::<Others> as fn(&_) -> _);
    black_box(ser_owned::<Dynamic> as fn(&_) -> _);
    black_box(ser_owned::<ProposalCategory> as fn(&_) -> _);
    black_box(ser_owned::<Vec<ProposalCategory>> as fn(&_) -> _);
    black_box(
        <ProposalCategory as Serialize>::serialize::<
            &mut Serializer<
                Vec<u8>,
                rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
            >,
        > as fn(_, _) -> _,
    );
    black_box(ser_named::<Uses<Proposal>> as fn(&_) -> _);
    black_box(ser_named::<Uses<StakingLink>> as fn(&_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        Address(H160([b; 20]))
    }

    #[test]
    fn staking_link_all_three_variants_encode_expected_msgpack_keys() {
        let r = ser_owned(&StakingLink::Requested { staking_user: addr(0x11) }).unwrap();
        assert_eq!(r[0], 0x81);
        assert!(r.windows(9).any(|w| w == b"Requested"));
        assert!(r.windows(12).any(|w| w == b"staking_user"));
        assert!(r.windows(42).any(|w| w == b"0x1111111111111111111111111111111111111111"));

        let t = ser_owned(&StakingLink::TradingUser { staking_user: addr(0x22) }).unwrap();
        assert_eq!(t[0], 0x81);
        assert!(t.windows(11).any(|w| w == b"TradingUser"));
        assert!(t.windows(12).any(|w| w == b"staking_user"));

        let s = ser_owned(&StakingLink::StakingUser { trading_user: addr(0x33) }).unwrap();
        assert_eq!(s[0], 0x81);
        assert!(s.windows(11).any(|w| w == b"StakingUser"));
        assert!(s.windows(12).any(|w| w == b"trading_user"));
    }

    #[test]
    fn proposal_owned_encodes_all_seven_fields_and_categories() {
        let votes: L1Map<Address, Vote> = [
            (addr(0xaa), Vote { choice: VoteChoice::Yes, weight: Wei(100) }),
            (addr(0xbb), Vote { choice: VoteChoice::Abstain, weight: Wei(50) }),
        ]
        .into_iter()
        .collect();
        let prop = Proposal {
            title: "t1".into(),
            description: "desc".into(),
            end: Time(NaiveDateTime { date: NonZeroI32::new(739000).unwrap(), secs: 10, frac: 0 }),
            votes,
            proposer: H160([0x44; 20]),
            quorum: Wei(999),
            category: ProposalCategory::Constitutional,
        };
        let bytes = ser_owned(&prop).unwrap();
        assert_eq!(bytes[0], 0x87);
        for key in [&b"title"[..], b"description", b"end", b"votes", b"proposer", b"quorum", b"category", b"constitutional"] {
            assert!(bytes.windows(key.len()).any(|w| w == key), "missing {:?}", std::str::from_utf8(key));
        }
    }

    #[test]
    fn proposal_handles_large_map_variant() {
        let votes: L1Map<Address, Vote> = (0u8..70)
            .map(|i| (addr(i), Vote { choice: VoteChoice::No, weight: Wei(i as u64) }))
            .collect();
        let prop = Proposal {
            title: "big".into(),
            description: "large-map".into(),
            end: Time(NaiveDateTime { date: NonZeroI32::new(739001).unwrap(), secs: 0, frac: 0 }),
            votes,
            proposer: H160([0x55; 20]),
            quorum: Wei(1),
            category: ProposalCategory::Electoral,
        };
        let bytes = ser_owned(&prop).unwrap();
        assert_eq!(bytes[0], 0x87);
        assert!(bytes.windows(9).any(|w| w == b"electoral"));
    }
}
