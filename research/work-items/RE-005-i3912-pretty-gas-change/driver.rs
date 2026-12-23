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
    More(RawMarginTier, RawMarginTier),
}
#[derive(Serialize)]
pub struct RawMarginTier {
    #[serde(rename = "lowerBound")]
    lower_bound: Unvalidated<u64>,
    #[serde(rename = "maxLeverage")]
    max_leverage: u8,
}
#[derive(Serialize)]
pub enum GasAuctionName {
    H,
    R,
    S,
}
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

impl Serialize for GasAuctionChange {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::D => s.serialize_unit_variant("GasAuctionChange", 0, "D"),
            Self::E(x) => s.serialize_newtype_variant("GasAuctionChange", 1, "E", x),
        }
    }
}
