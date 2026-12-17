//! Diagnostic text written by the upper-half visitor implementations.
use std::fmt::{Formatter, Result};

macro_rules! descriptions {
    ($($name:ident => $text:literal),+ $(,)?) => {
        $(
            #[no_mangle]
            #[inline(never)]
            pub fn $name(_: &(), f: &mut Formatter<'_>) -> Result {
                f.write_str($text)
            }
        )+
        fn main() {
            std::hint::black_box([$($name as fn(&(), &mut Formatter<'_>) -> Result),+]);
        }
    };
}

descriptions! {
    nonce => "tuple struct Nonce",
    user_nonce => "struct UserAndNonce",
    main_agent => "struct MainAgent",
    extra_agent => "struct ExtraAgent",
    context => "struct Context",
    agent_tracker => "struct AgentTracker",
    system_nonce => "tuple struct SystemNonce",
    multisig_tracker => "struct MultiSigTracker",
    multisig_signers => "struct MultiSigSigners",
    hyperliquidity => "struct Hyperliquidity",
    decibps => "tuple struct Decibps",
    fp_decimal => "tuple struct FpDecimal",
    nonce_set => "tuple struct NonceSetDe",
}
