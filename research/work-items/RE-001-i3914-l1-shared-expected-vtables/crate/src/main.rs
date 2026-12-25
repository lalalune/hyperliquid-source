//! l1-shared visitor types whose dyn serde::de::Expected vtables node #115 keeps.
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
visitor!(NoVoterVisitor, "enum NoVoter", expected_0);
visitor!(AgentTrackerVisitor, "struct AgentTracker", expected_1);
visitor!(ContextVisitor, "struct Context", expected_2);
visitor!(ExtraAgentVisitor, "struct ExtraAgent", expected_3);
visitor!(HyperliquidityVisitor, "struct Hyperliquidity", expected_4);
visitor!(MainAgentVisitor, "struct MainAgent", expected_5);
visitor!(MultiSigSignersVisitor, "struct MultiSigSigners", expected_6);
visitor!(MultiSigTrackerVisitor, "struct MultiSigTracker", expected_7);
visitor!(MultiSigVecDataVisitor, "struct MultiSigVecData", expected_8);
visitor!(RawSignatureTrackerVisitor, "struct RawSignatureTracker", expected_9);
visitor!(UserAndNonceVisitor, "struct UserAndNonce", expected_10);
visitor!(DecibpsVisitor, "tuple struct Decibps", expected_11);
visitor!(FpDecimalVisitor, "tuple struct FpDecimal", expected_12);
visitor!(NRoundsVisitor, "tuple struct NRounds", expected_13);
visitor!(NonceVisitor, "tuple struct Nonce", expected_14);
visitor!(NonceSetDeVisitor, "tuple struct NonceSetDe", expected_15);
visitor!(RoundVisitor, "tuple struct Round", expected_16);
visitor!(SystemNonceVisitor, "tuple struct SystemNonce", expected_17);

fn main() {
    let all: [fn() -> &'static dyn Expected; 18] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12, expected_13, expected_14, expected_15, expected_16, expected_17];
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
