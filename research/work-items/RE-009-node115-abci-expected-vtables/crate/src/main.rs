//! abci visitor types whose dyn serde::de::Expected vtables node #115 keeps.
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
visitor!(AbciStateDeVisitor, "struct AbciStateDe", expected_0);
visitor!(ColdHardQuorumPolicyVisitor, "unit struct ColdHardQuorumPolicy", expected_1);
visitor!(L1TxHashVisitor, "tuple struct L1TxHash", expected_2);
visitor!(HashHardQuorumVisitor, "struct HashHardQuorum", expected_3);
visitor!(HardforkHashTrackerVisitor, "struct HardforkHashTracker", expected_4);
visitor!(HashSignatureTrackerVisitor, "struct HashSignatureTracker", expected_5);
visitor!(NoopHardQuorumPolicyVisitor, "unit struct NoopHardQuorumPolicy", expected_6);
visitor!(QuorumStatusVisitor, "enum QuorumStatus", expected_7);
visitor!(AbciDigestVisitor, "tuple struct AbciDigest", expected_8);
visitor!(LtHashVisitor, "struct LtHash", expected_9);
visitor!(LtHashesVisitor, "struct LtHashes", expected_10);
visitor!(ColdQuorumL1HashVisitor, "struct ColdQuorumL1Hash", expected_11);

fn main() {
    let all: [fn() -> &'static dyn Expected; 12] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11];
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
