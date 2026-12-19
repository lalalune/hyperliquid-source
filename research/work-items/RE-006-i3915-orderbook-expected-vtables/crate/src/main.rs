//! Orderbook types whose dyn serde::de::Expected and dyn Debug vtables node #115 keeps.
use core::fmt;
use serde_core::de::{Expected, Visitor};

macro_rules! visitor {
    ($t:ident, $s:literal, $f:ident) => {
        pub struct $t;
        impl<'de> Visitor<'de> for $t {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str($s)
            }
        }
        #[inline(never)]
        pub fn $f() -> &'static dyn Expected {
            &$t
        }
    };
}
visitor!(TwapTriggerVisitor, "struct TwapTrigger", expected_0);
visitor!(TwapScheduleVisitor, "struct TwapSchedule", expected_1);
visitor!(BookOrderVisitor, "struct BookOrder", expected_2);
visitor!(TrailingStopOrderVisitor, "struct TrailingStopOrder", expected_3);
visitor!(LevelSummaryVisitor, "struct LevelSummary", expected_4);
visitor!(WaitingTwapVisitor, "struct WaitingTwap", expected_5);
visitor!(TriggerOrderVisitor, "struct TriggerOrder", expected_6);
visitor!(TwapWireSerdeVisitor, "struct TwapWireSerde", expected_7);
visitor!(OrderWireSerdeVisitor, "struct OrderWireSerde", expected_8);
visitor!(ModifyWireVisitor, "struct ModifyWire", expected_9);
visitor!(LevelVisitor, "struct Level", expected_10);
visitor!(OpenOrderTrackerVisitor, "struct OpenOrderTracker", expected_11);
visitor!(SlabVisitor, "struct Slab", expected_12);
visitor!(CloidTrackerVisitor, "struct CloidTracker", expected_13);

#[derive(Debug)]
pub enum Side {
    Bid,
    Ask,
}

#[inline(never)]
pub fn debug_side() -> &'static dyn fmt::Debug {
    &Side::Ask
}


#[derive(Debug)]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Debug)]
pub struct Px(pub core::num::NonZeroU64);

#[derive(Debug)]
pub struct Sz(pub u64);

#[derive(Debug)]
pub struct Oid(pub u64);

#[derive(Debug)]
pub struct TwapId(pub u64);

#[derive(Debug)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: Px,
    pub tpsl: Tpsl,
}

#[derive(Debug)]
pub struct LevelSummary {
    pub sz: Sz,
    pub n_orders: usize,
}

#[derive(Debug)]
pub struct PriorityKey {
    pub priority_rate: u32,
    pub oid: Oid,
}

#[derive(Debug)]
pub enum OrderDescription {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BoleLiquidation,
    TwapSlice(TwapId),
    TrailingStopMarket,
}

#[inline(never)]
pub fn debug_refs(k: usize) -> &'static dyn fmt::Debug {
    match k {
        0 => &&Oid(7),
        1 => &&LevelSummary { sz: Sz(1), n_orders: 2 },
        2 => &&PriorityKey { priority_rate: 3, oid: Oid(4) },
        3 => &&Trigger { is_market: true, trigger_px: Px(core::num::NonZeroU64::MIN), tpsl: Tpsl::Sl },
        _ => &OrderDescription::TwapSlice(TwapId(5)),
    }
}

fn main() {
    let all: [fn() -> &'static dyn Expected; 14] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12, expected_13];
    for f in all {
        let e = std::hint::black_box(f)();
        println!("{}", format_args!("{}", Wrap(e)));
    }
    println!("{:?}", std::hint::black_box(debug_side)());
    for k in 0..5 {
        println!("{:?}", std::hint::black_box(debug_refs)(std::hint::black_box(k)));
    }
}

struct Wrap(&'static dyn Expected);

impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
