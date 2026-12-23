//! bridge visitor types whose dyn serde::de::Expected vtables node #115 keeps.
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
visitor!(EthEventIdVisitor, "struct EthEventId", expected_0);
visitor!(Bridge2Visitor, "struct Bridge2", expected_1);
visitor!(PendingWithdrawalsVisitor, "struct PendingWithdrawals", expected_2);
visitor!(FinishedDepositVisitor, "struct FinishedDeposit", expected_3);
visitor!(DepositVoteStatsVisitor, "struct DepositVoteStats", expected_4);
visitor!(UserAndUsdVisitor, "struct UserAndUsd", expected_5);
visitor!(TotalWithdrawalVisitor, "struct TotalWithdrawal", expected_6);
visitor!(DestinationAndUsdVisitor, "struct DestinationAndUsd", expected_7);
visitor!(BridgeValidatorSetVisitor, "struct BridgeValidatorSet", expected_8);
visitor!(DestinationChainIdVisitor, "tuple struct DestinationChainId", expected_9);
visitor!(BridgeEpochVisitor, "tuple struct BridgeEpoch", expected_10);
visitor!(BridgeValidatorVisitor, "tuple struct BridgeValidator", expected_11);
visitor!(EventTypeVisitor, "enum EventType", expected_12);

fn main() {
    let all: [fn() -> &'static dyn Expected; 13] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12];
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
