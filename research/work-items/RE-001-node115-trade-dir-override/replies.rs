#![forbid(unsafe_code)]
use serde::Serialize;

mod direction {
    use serde::Serialize;
    pub enum Side {
        Bid,
        Ask,
    }
    impl Serialize for Side {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Side::Bid => s.serialize_unit_variant("Side", 0, "B"),
                Side::Ask => s.serialize_unit_variant("Side", 1, "A"),
            }
        }
    }
}
use direction::Side;
#[derive(Serialize)]
pub enum OutcomeAction {
    SplitOutcome,
    MergeOutcome,
    NegateOutcome,
    MergeQuestion,
}
#[derive(Serialize)]
pub enum Kind {
    Na,
    LiquidatedCross(Side),
    LiquidatedIsolated(Side),
    Settlement,
    AutoDeleveraging,
    NetChildVaultPositions,
    LiquidatedMarket,
    SpotDustConversion,
    BoleBackstopLiquidation,
    BolePartialLiquidation,
    OutcomeUserAction(OutcomeAction),
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;

struct Displayed(u64);
impl Serialize for Displayed {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
fn main() {
    use std::hint::black_box as keep;
    keep(Kind::serialize::<Json> as *const ());
    keep(Side::serialize::<Json> as *const ());
    keep(serde_json::to_vec::<Displayed> as fn(&_) -> _);
    keep(serde_json::to_vec_pretty::<Displayed> as fn(&_) -> _);
    keep(Vec::<u8>::reserve as fn(&mut _, usize));
    keep(Vec::<u64>::reserve as fn(&mut _, usize));
}
