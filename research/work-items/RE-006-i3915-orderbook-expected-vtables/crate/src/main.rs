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

fn main() {
    let all: [fn() -> &'static dyn Expected; 14] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12, expected_13];
    for f in all {
        let e = std::hint::black_box(f)();
        println!("{}", format_args!("{}", Wrap(e)));
    }
    println!("{:?}", std::hint::black_box(debug_side)());
}

struct Wrap(&'static dyn Expected);

impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
