//! RE-005 / #3912: independently authored clean-room Rust reconstruction of the
//! node #115 action-wire internally tagged MultiSig MessagePack serializer:
//!   - 0x3c26bf0..0x3c26dc3 (467 B): <MultiSigAction as Serialize>::serialize::<
//!     serde::__private::ser::TaggedSerializer<&mut rmp_serde::Serializer<..>>>
//!     (the `"type": "multiSig"` arm of the tagged `Action` enum, called from 0x36b3b64
//!     inside the 92-variant rmp `Action::serialize` at 0x36b1600).
#![forbid(unsafe_code)]

use ethers_core::types::{H160, U256};
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Signature wire struct (own module, as its serializers sit in separate node CGUs).
pub mod signature {
    use super::*;

    #[derive(Clone, Copy, Serialize)]
    pub struct Signature {
        pub r: U256,
        pub s: U256,
        pub v: u8,
    }
}

/// MultiSig wire structs (own module: node #115 places their serializers at 0x3c26bf0..0x3c27a17,
/// away from the tagged `Action` dispatcher at 0x36b1600).
pub mod multi_sig {
    use super::action::Action;
    use super::signature::Signature;
    use super::*;

    #[derive(Serialize)]
    pub struct UnvalidatedCollection<T>(pub Vec<T>);

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MultiSigPayload<'a> {
        pub multi_sig_user: H160,
        pub outer_signer: H160,
        pub action: &'a Action<'a>,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MultiSigAction<'a> {
        pub signature_chain_id: U256,
        pub signatures: UnvalidatedCollection<Signature>,
        pub payload: MultiSigPayload<'a>,
    }
}

/// Internally tagged action enum (own module).
pub mod action {
    use super::multi_sig::MultiSigAction;
    use super::*;

    #[derive(Serialize)]
    pub struct NoopAction {
        pub nonce: u64,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UsdSendAction {
        pub destination: H160,
        pub amount: String,
        pub time: u64,
    }

    // Stand-in variants: node #115 Action has 92 variants (0x36b1600 is 10,621 B),
    // which keeps the action module its own codegen unit. No wire-schema claim.
    #[derive(Serialize, Default)]
    pub struct Filler0 { pub f0: u64, pub f1: H160 }

    #[derive(Serialize, Default)]
    pub struct Filler1 { pub f0: u32, pub f1: bool, pub f2: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler2 { pub f0: Vec<u64>, pub f1: U256, pub f2: i64, pub f3: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler3 { pub f0: u8, pub f1: u64, pub f2: H160, pub f3: String, pub f4: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler4 { pub f0: String, pub f1: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler5 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler6 { pub f0: i64, pub f1: u8, pub f2: u64, pub f3: H160 }

    #[derive(Serialize, Default)]
    pub struct Filler7 { pub f0: H160, pub f1: String, pub f2: u32, pub f3: bool, pub f4: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler8 { pub f0: bool, pub f1: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler9 { pub f0: U256, pub f1: i64, pub f2: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler10 { pub f0: u64, pub f1: H160, pub f2: String, pub f3: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler11 { pub f0: u32, pub f1: bool, pub f2: Option<u64>, pub f3: Vec<u64>, pub f4: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler12 { pub f0: Vec<u64>, pub f1: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler13 { pub f0: u8, pub f1: u64, pub f2: H160 }

    #[derive(Serialize, Default)]
    pub struct Filler14 { pub f0: String, pub f1: u32, pub f2: bool, pub f3: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler15 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: U256, pub f3: i64, pub f4: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler16 { pub f0: i64, pub f1: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler17 { pub f0: H160, pub f1: String, pub f2: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler18 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64>, pub f3: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler19 { pub f0: U256, pub f1: i64, pub f2: u8, pub f3: u64, pub f4: H160 }

    #[derive(Serialize, Default)]
    pub struct Filler20 { pub f0: u64, pub f1: H160 }

    #[derive(Serialize, Default)]
    pub struct Filler21 { pub f0: u32, pub f1: bool, pub f2: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler22 { pub f0: Vec<u64>, pub f1: U256, pub f2: i64, pub f3: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler23 { pub f0: u8, pub f1: u64, pub f2: H160, pub f3: String, pub f4: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler24 { pub f0: String, pub f1: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler25 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler26 { pub f0: i64, pub f1: u8, pub f2: u64, pub f3: H160 }

    #[derive(Serialize, Default)]
    pub struct Filler27 { pub f0: H160, pub f1: String, pub f2: u32, pub f3: bool, pub f4: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler28 { pub f0: bool, pub f1: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler29 { pub f0: U256, pub f1: i64, pub f2: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler30 { pub f0: u64, pub f1: H160, pub f2: String, pub f3: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler31 { pub f0: u32, pub f1: bool, pub f2: Option<u64>, pub f3: Vec<u64>, pub f4: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler32 { pub f0: Vec<u64>, pub f1: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler33 { pub f0: u8, pub f1: u64, pub f2: H160 }

    #[derive(Serialize, Default)]
    pub struct Filler34 { pub f0: String, pub f1: u32, pub f2: bool, pub f3: Option<u64> }

    #[derive(Serialize, Default)]
    pub struct Filler35 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: U256, pub f3: i64, pub f4: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler36 { pub f0: i64, pub f1: u8 }

    #[derive(Serialize, Default)]
    pub struct Filler37 { pub f0: H160, pub f1: String, pub f2: u32 }

    #[derive(Serialize, Default)]
    pub struct Filler38 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64>, pub f3: U256 }

    #[derive(Serialize, Default)]
    pub struct Filler39 { pub f0: U256, pub f1: i64, pub f2: u8, pub f3: u64, pub f4: H160 }

    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "camelCase")]
    pub enum Action<'a> {
        Noop(NoopAction),
        UsdSend(UsdSendAction),
        MultiSig(MultiSigAction<'a>),
        Filler0(Filler0),
        Filler1(Filler1),
        Filler2(Filler2),
        Filler3(Filler3),
        Filler4(Filler4),
        Filler5(Filler5),
        Filler6(Filler6),
        Filler7(Filler7),
        Filler8(Filler8),
        Filler9(Filler9),
        Filler10(Filler10),
        Filler11(Filler11),
        Filler12(Filler12),
        Filler13(Filler13),
        Filler14(Filler14),
        Filler15(Filler15),
        Filler16(Filler16),
        Filler17(Filler17),
        Filler18(Filler18),
        Filler19(Filler19),
        Filler20(Filler20),
        Filler21(Filler21),
        Filler22(Filler22),
        Filler23(Filler23),
        Filler24(Filler24),
        Filler25(Filler25),
        Filler26(Filler26),
        Filler27(Filler27),
        Filler28(Filler28),
        Filler29(Filler29),
        Filler30(Filler30),
        Filler31(Filler31),
        Filler32(Filler32),
        Filler33(Filler33),
        Filler34(Filler34),
        Filler35(Filler35),
        Filler36(Filler36),
        Filler37(Filler37),
        Filler38(Filler38),
        Filler39(Filler39),
    }
}

/// Direct (untagged) MultiSigAction encoding, as used by node `rmp_signable.rs:14:55`
/// (0x3c267e0 -> 0x3c27530); it gives `serialize_field::<&MultiSigPayload>` its second caller.
pub mod rmp_signable {
    use super::multi_sig::MultiSigAction;

    #[inline(never)]
    pub fn encode_multisig_named(m: &MultiSigAction<'_>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(m)
    }
}

use action::*;
use multi_sig::*;
use signature::*;

#[inline(never)]
pub fn encode_named(a: &Action<'_>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}

#[inline(never)]
pub fn encode_unnamed(a: &Action<'_>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(a)
}

fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<MultiSigAction<'_>>(), 104);
    assert_eq!(offset_of!(MultiSigAction<'_>, signatures), 0);
    assert_eq!(offset_of!(MultiSigAction<'_>, payload), 24);
    assert_eq!(offset_of!(MultiSigAction<'_>, signature_chain_id), 72);

    let inner = Action::Noop(NoopAction { nonce: 7 });
    let a = Action::MultiSig(MultiSigAction {
        signature_chain_id: U256::from(0x66eee_u64),
        signatures: UnvalidatedCollection(vec![Signature { r: U256::from(1u64), s: U256::from(2u64), v: 27 }]),
        payload: MultiSigPayload {
            multi_sig_user: H160::from([0x11; 20]),
            outer_signer: H160::from([0x22; 20]),
            action: &inner,
        },
    });
    let named = encode_named(black_box(&a)).unwrap();
    assert_eq!(named[0], 0x84);
    assert_eq!(&named[1..6], b"\xa4type");
    assert_eq!(&named[6..15], b"\xa8multiSig");
    assert_eq!(&named[15..32], b"\xb0signatureChainId");
    let unnamed = encode_unnamed(black_box(&a)).unwrap();
    assert_eq!(unnamed[0], 0x94);
    assert_eq!(&unnamed[1..10], b"\xa8multiSig");
    let u = Action::UsdSend(UsdSendAction { destination: H160::zero(), amount: "1".into(), time: 3 });
    assert!(!encode_named(black_box(&u)).unwrap().is_empty());
    if let Action::MultiSig(m) = &a {
        let direct = rmp_signable::encode_multisig_named(black_box(m)).unwrap();
        assert_eq!(direct[0], 0x83);
        assert_eq!(&direct[1..18], b"\xb0signatureChainId");
        assert_eq!(&named[15..], &direct[1..]);
    }
    for k in 0..3u8 {
        let f = Action::Filler3(Filler3 { f0: k, ..Default::default() });
        assert!(!encode_named(black_box(&f)).unwrap().is_empty());
    }
    println!("ok");
}
