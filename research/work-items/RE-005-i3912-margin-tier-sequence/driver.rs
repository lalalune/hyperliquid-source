use node115_alt_trading_action_serialize::unvalidated::Unvalidated;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Entry = Option<Unvalidated<std::num::NonZeroU64>>;
type Count = Option<Unvalidated<u64>>;
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
}
#[derive(Serialize)]
pub enum VoteGlobalAction {
    F(GasAuctionName, GasAuctionChange),
    N {
        s: Entry,
        j: Entry,
    },
    #[serde(rename = "gg")]
    Gg {
        i: bool,
        s: Unvalidated<u64>,
    },
    #[serde(rename = "tt")]
    Tt {
        d: Option<node115_alt_trading_action_serialize::unvalidated::UnvalidatedString>,
        r: Unvalidated<u64>,
    },
    // Extra tuple callers for generic code generation, outside the wire model.
    Probe(Entry, Count),
    Extra(RawMarginTable, Rows, Words),
    More {
        g: RawMarginTable,
        h: RawMarginTable,
    },
}
#[repr(C)]
pub struct RawMarginTier {
    lower_bound: Unvalidated<u64>,
    max_leverage: Unvalidated<MaxLeverage>,
}
impl Serialize for RawMarginTier {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("RawMarginTier", 2)?;
        st.serialize_field("lowerBound", &self.lower_bound)?;
        st.serialize_field("maxLeverage", &self.max_leverage)?;
        st.end()
    }
}
#[derive(Serialize)]
pub enum GasAuctionName {
    H,
    R,
    S,
}
#[derive(Serialize)]
pub enum GasAuctionChange {
    D,
    E(GasAuctionChangeParams),
}
#[derive(Serialize)]
pub struct GasAuctionChangeParams {
    d: Entry,
    s: Count,
    i: Entry,
    m: Unvalidated<u64>,
}
fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}

use node115_alt_trading_action_serialize::unvalidated::UnvalidatedString;
#[derive(Serialize)]
pub struct MaxLeverage(std::num::NonZeroU8);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable {
    description: UnvalidatedString,
    margin_tiers: Rows,
}

pub struct Rows(Tiers);
impl Serialize for Rows {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let f = std::hint::black_box(
            S::serialize_newtype_struct::<Tiers>
                as fn(S, &'static str, &Tiers) -> Result<S::Ok, S::Error>,
        );
        f(s, "UnvalidatedCollection", &self.0)
    }
}
pub struct Words(String);
impl Serialize for Words {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let f = std::hint::black_box(
            S::serialize_newtype_struct::<String>
                as fn(S, &'static str, &String) -> Result<S::Ok, S::Error>,
        );
        f(s, "UnvalidatedCollection", &self.0)
    }
}

pub struct Tiers(Vec<RawMarginTier>);
impl Serialize for Tiers {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        #[cfg(not(late))]
        let iter = self.0.iter();
        #[cfg(late)]
        let iter_len = self.0.len();
        #[cfg(not(late))]
        let iter_len = iter.len();
        let mut seq = s.serialize_seq(Some(iter_len))?;
        #[cfg(late)]
        let iter = self.0.iter();
        for tier in iter {
            seq.serialize_element(tier)?;
        }
        seq.end()
    }
}
