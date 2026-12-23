//! consensus visitor types whose dyn serde::de::Expected vtables node #115 keeps.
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
visitor!(SignatureTrackerVisitor, "tuple struct SignatureTracker", expected_0);
visitor!(MempoolVisitor, "struct Mempool", expected_1);
visitor!(BuildBlockContextVisitor, "struct BuildBlockContext", expected_2);
visitor!(ValidatorHardPolicyVisitor, "struct ValidatorHardPolicy", expected_3);
visitor!(MakeQuorumStateVisitor, "struct MakeQuorumState", expected_4);
visitor!(ValidatorConfigVisitor, "struct ValidatorConfig", expected_5);
visitor!(ColdHardVoterVisitor, "tuple struct ColdHardVoter", expected_6);
visitor!(L1HashVisitor, "tuple struct L1Hash", expected_7);
visitor!(SignatureTrackerNameVisitor, "enum SignatureTrackerName", expected_8);
visitor!(HeartbeatJailingConfigVisitor, "struct HeartbeatJailingConfig", expected_9);
visitor!(ValidatorVisitor, "tuple struct Validator", expected_10);

fn main() {
    let all: [fn() -> &'static dyn Expected; 11] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10];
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
