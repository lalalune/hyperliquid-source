//! Visitor types referenced by foundation code whose dyn serde::de::Expected vtables node #115 keeps.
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
visitor!(V0, "Error", expected_0);
visitor!(V1, "a map or a sequence of tuples", expected_1);
visitor!(V2, "a nonzero u64", expected_2);
visitor!(V3, "a tuple of size 2", expected_3);
visitor!(V4, "field identifier", expected_4);
visitor!(V5, "struct AddCrossScaledVlm", expected_5);
visitor!(V6, "struct BackstopLiquidator", expected_6);
visitor!(V7, "struct CumFunding", expected_7);
visitor!(V8, "struct DepositVoteStats", expected_8);
visitor!(V9, "struct ErrDurGuard", expected_9);
visitor!(V10, "struct EvmUserState", expected_10);
visitor!(V11, "struct GasAuction", expected_11);
visitor!(V12, "struct Hardfork", expected_12);
visitor!(V13, "struct LocusMisc", expected_13);
visitor!(V14, "struct Mempool", expected_14);
visitor!(V15, "struct PriorityGasPaid", expected_15);
visitor!(V16, "struct ReferralState", expected_16);
visitor!(V17, "struct ScaledAndRawVlm", expected_17);
visitor!(V18, "struct ScheduledCancel", expected_18);
visitor!(V19, "struct TwapHeapKey", expected_19);
visitor!(V20, "struct UserBalance", expected_20);
visitor!(V21, "struct UserState", expected_21);
visitor!(V22, "struct UserStateSerde", expected_22);
visitor!(V23, "struct UserTokenLegState", expected_23);
visitor!(V24, "struct UserTokenState", expected_24);
visitor!(V25, "struct ValidatorL1StreamTracker", expected_25);
visitor!(V26, "struct variant SetUsdcRouting::PreferCct", expected_26);

fn main() {
    let all: [fn() -> &'static dyn Expected; 27] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12, expected_13, expected_14, expected_15, expected_16, expected_17, expected_18, expected_19, expected_20, expected_21, expected_22, expected_23, expected_24, expected_25, expected_26];
    for f in all {
        let e = std::hint::black_box(f)();
        println!("{}", format_args!("{}", Wrap(e)));
    }
}

struct Wrap(&'static dyn Expected);

impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
