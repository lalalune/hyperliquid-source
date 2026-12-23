// MIT. Visitor labels follow the project alt-chain diagnostics.
use serde_core::de::{Expected, Visitor};
use std::fmt;

macro_rules! visitors {
    ($($name:ident => $prefix:literal),+ $(,)?) => {
        $(
            struct $name;
            impl<'de> Visitor<'de> for $name {
                type Value = ();
                fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                    out.write_str(concat!($prefix, stringify!($name)))
                }
            }
        )+
        fn main() {
            std::hint::black_box(&[$(&$name as &dyn Expected),+]);
        }
    }
}

visitors! {
    VoteWeight => "tuple struct ",
    VoteChoice => "enum ",
    CValidator => "tuple struct ",
    Proposal => "struct ",
    ProposalCategory => "enum ",
    CSigner => "tuple struct ",
    Vote => "struct ",
    StakingUser => "struct variant StakingLink::",
    Requested => "struct variant StakingLink::",
    TradingUser => "struct variant StakingLink::",
    StakingLinkTracker => "struct ",
    StakingLink => "enum ",
    VoteTracker => "tuple struct ",
    CValidatorProfile => "struct ",
    EpochValues => "struct ",
    ValidatorState => "struct ",
    CValidatorStake => "struct ",
    ValidatorL1VoteTracker => "struct ",
    CWithdrawal => "struct ",
    EpochTracker => "struct ",
    EpochState => "struct ",
    CValidatorStakes => "struct ",
    Staking => "struct ",
    CValidatorState => "struct ",
    Delegation => "struct ",
    Delegations => "struct ",
    RetiredSigner => "struct ",
    CStaking => "struct ",
    EpochDelegation => "struct ",
    L1VoteStakes => "struct ",
    L1ValidatorStakes => "tuple struct ",
}
