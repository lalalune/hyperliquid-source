// SPDX-License-Identifier: MIT
use std::fmt::{Formatter, Result};

pub trait Expected: Sync {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result;
}

macro_rules! expectations {
    ($($visitor:ident => $description:literal),+ $(,)?) => {
        $(
            struct $visitor;
            impl Expected for $visitor {
                fn fmt(&self, f: &mut Formatter<'_>) -> Result {
                    f.write_str($description)
                }
            }
        )+
        #[no_mangle]
        pub static VISITORS: &[&dyn Expected] = &[$(&$visitor),+];
    };
}

expectations! {
    Mode => "enum VaultSpotMode",
    Owner => "struct Ownership",
    Parent => "struct ParentVaultState",
    Links => "struct Relationships",
    Sub => "struct SubAccount",
    Tracker => "struct SubAccountTracker",
    Vault => "struct Vault",
    Vote => "struct VoteGlobalVaultModification",
    ParentVariant => "struct variant VaultRelationship::Parent",
    Share => "tuple struct Share",
}
