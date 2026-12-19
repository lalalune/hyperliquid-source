use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("../../../../../../src/node115-fees/src/referrer_entry.rs");
#[no_mangle]
#[inline(never)]
pub fn quantity_text(x: f64) -> String {
    referral_quantity(x)
}
use amounts::Amount;
mod amounts {
    use super::*;
    pub struct Amount(f64);
    impl Serialize for Amount {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&quantity_text(self.0))
        }
    }
}
pub struct Address(Hex);
pub struct Hex([u8; 20]);
impl Serialize for Hex {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut bytes = [b'0'; 42];
        bytes[1] = b'x';
        let digits = b"0123456789abcdef";
        for (b, p) in self.0.iter().zip(bytes[2..].chunks_exact_mut(2)) {
            p[0] = digits[(b >> 4) as usize];
            p[1] = digits[(b & 15) as usize];
        }
        s.serialize_str(std::str::from_utf8(&bytes).unwrap())
    }
}
impl Serialize for Address {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Address", &self.0)
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    cum_vlm: Amount,
    cum_rewarded_fees_since_referred: Amount,
    cum_fees_rewarded_to_referrer: Amount,
}

pub enum Tokens {
    Ring(VecDeque<(u32, Stats)>),
    Tree(BTreeMap<u32, Stats>),
}

enum Rows<'a> {
    Ring(std::collections::vec_deque::Iter<'a, (u32, Stats)>),
    Tree(std::collections::btree_map::Iter<'a, u32, Stats>),
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u32, &'a Stats);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
impl Serialize for Tokens {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(match self {
            Self::Ring(r) => Rows::Ring(r.iter()),
            Self::Tree(t) => Rows::Tree(t.iter()),
        })
    }
}
type Referrer = ReferrerEntry<Tokens, Amount, Address>;
#[inline(never)]
fn token_map<S: SerializeStruct>(s: &mut S, t: &Tokens) -> Result<(), S::Error> {
    s.serialize_field("tokenToState", t)
}
impl Serialize for Referrer {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Referrer", 6)?;
        st.serialize_field("cumVlm", &self.vlm)?;
        st.serialize_field("cumRewardedFeesSinceReferred", &self.fees)?;
        st.serialize_field("cumFeesRewardedToReferrer", &self.reward)?;
        st.serialize_field("timeJoined", &self.time)?;
        st.serialize_field("user", &self.user)?;
        token_map(&mut st, &self.tokens)?;
        st.end()
    }
}
#[no_mangle]
pub fn write_ref(
    r: &Referrer,
    s: &mut rmp_serde::Serializer<&mut Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}
#[no_mangle]
pub fn write_stats(
    r: &Stats,
    s: &mut rmp_serde::Serializer<&mut Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}

#[no_mangle]
pub fn write_addr(
    r: &Hex,
    s: &mut rmp_serde::Serializer<&mut Vec<u8>>,
    name: &'static str,
) -> Result<(), rmp_serde::encode::Error> {
    s.serialize_newtype_struct(name, r)
}
#[derive(Serialize)]
pub struct UserPair {
    pub payer: Address,
    pub receiver: Address,
}
#[no_mangle]
pub fn write_pair(
    r: &UserPair,
    s: &mut rmp_serde::Serializer<&mut Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}
#[no_mangle]
pub fn write_rows(
    r: &VecDeque<(u32, Stats)>,
    s: &mut rmp_serde::Serializer<&mut Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}
#[no_mangle]
pub fn write_map(
    r: &BTreeMap<u32, Stats>,
    s: &mut rmp_serde::Serializer<&mut Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyData {
    pub code: String,
    pub n_referrals: usize,
    pub referral_states: Vec<Referrer>,
}
#[derive(Serialize)]
#[serde(tag = "stage", content = "data", rename_all = "camelCase")]
pub enum ReferrerState {
    NeedToTrade { required: Amount },
    NeedToCreateCode,
    Ready(ReadyData),
}
#[no_mangle]
pub fn write_state(
    r: &ReferrerState,
    s: &mut rmp_serde::Serializer<&mut Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}
#[no_mangle]
pub fn named_state(r: &ReferrerState) -> Vec<u8> {
    rmp_serde::to_vec_named(r).unwrap()
}
#[no_mangle]
pub fn json_state(r: &ReferrerState) -> Vec<u8> {
    serde_json::to_vec(r).unwrap()
}
type Named = rmp_serde::Serializer<Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
#[no_mangle]
pub fn owned_state(r: &ReferrerState, s: &mut Named) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}
#[no_mangle]
pub fn pretty_state(r: &ReferrerState, s: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>) -> Result<(), serde_json::Error> {
    r.serialize(s)
}
#[no_mangle]
pub fn owned_ref(r: &Referrer, s: &mut Named) -> Result<(), rmp_serde::encode::Error> {
    r.serialize(s)
}
