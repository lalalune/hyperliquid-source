//! RE-005 / #3912: Independently authored clean-room Rust reconstruction of
//! node #115 action-wire MultiSig, MultiSigPayload, and Signature MessagePack
//! serializers:
//!   - 0x3c27530..0x3c27681 (337 B): <MultiSig as Serialize>::serialize (rmp_serde)
//!   - 0x3d2fb50..0x3d2fd25 (469 B): <rmp_serde::encode::Compound as SerializeStruct>::serialize_field::<&MultiSigPayload>
//!   - 0x2dd2be0..0x2dd2d65 (389 B): <Signature as Serialize>::serialize (rmp_serde, CGU 1)
//!   - 0x46e1500..0x46e1685 (389 B): <Signature as Serialize>::serialize (rmp_serde, CGU 2)
//!   - 0x53d7120..0x53d72a5 (389 B): <Signature as Serialize>::serialize (rmp_serde, CGU 3)
#![forbid(unsafe_code)]

use ethers_core::types::{H160, U256};
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Action {
    pub tag: u64,
    pub value: u64,
    pub asset: u32,
    pub buy: u8,
    pub rest: [u8; 219],
}

impl Serialize for Action {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        let a = black_box(self);
        let mut map = se.serialize_struct("Action", 1)?;
        map.serialize_field("type", if a.tag == 0x86 { "noop" } else { "other" })?;
        map.end()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Serialize)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}

#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub Vec<T>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigPayload<'a> {
    pub multi_sig_user: H160,
    pub outer_signer: H160,
    pub action: &'a Action,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSig<'a> {
    pub signature_chain_id: U256,
    pub signatures: UnvalidatedCollection<Signature>,
    pub payload: MultiSigPayload<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AltPayloadHolder<'a> {
    pub extra: u64,
    pub payload: MultiSigPayload<'a>,
}

#[inline(never)]
pub fn encode_multisig_named(m: &MultiSig<'_>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(m)
}

#[inline(never)]
pub fn encode_multisig_unnamed(m: &MultiSig<'_>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(m)
}

#[inline(never)]
pub fn encode_alt_named(a: &AltPayloadHolder<'_>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}

fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<MultiSig<'_>>(), 104);
    assert_eq!(offset_of!(MultiSig<'_>, signatures), 0);
    assert_eq!(offset_of!(MultiSig<'_>, payload), 24);
    assert_eq!(offset_of!(MultiSig<'_>, signature_chain_id), 72);
    assert_eq!(size_of::<MultiSigPayload<'_>>(), 48);
    assert_eq!(offset_of!(MultiSigPayload<'_>, action), 0);
    assert_eq!(offset_of!(MultiSigPayload<'_>, multi_sig_user), 8);
    assert_eq!(offset_of!(MultiSigPayload<'_>, outer_signer), 28);
    assert_eq!(size_of::<Signature>(), 72);

    let act = Action {
        tag: 0x86,
        value: 0,
        asset: 0,
        buy: 0,
        rest: [0; 219],
    };
    let m = MultiSig {
        signature_chain_id: U256::from(0x66eee_u64),
        signatures: UnvalidatedCollection(vec![Signature {
            r: U256::from(1u64),
            s: U256::from(2u64),
            v: 27,
        }]),
        payload: MultiSigPayload {
            multi_sig_user: H160::from([0x11; 20]),
            outer_signer: H160::from([0x22; 20]),
            action: &act,
        },
    };
    let alt = AltPayloadHolder {
        extra: 7,
        payload: MultiSigPayload {
            multi_sig_user: H160::from([0x33; 20]),
            outer_signer: H160::from([0x44; 20]),
            action: &act,
        },
    };
    let named = encode_multisig_named(black_box(&m)).unwrap();
    let unnamed = encode_multisig_unnamed(black_box(&m)).unwrap();
    let alt_out = encode_alt_named(black_box(&alt)).unwrap();
    // Behavioral sanity checks on the MessagePack wire encoding:
    // Named MultiSig is a 3-entry fixmap (0x83) starting with key "signatureChainId".
    assert_eq!(named[0], 0x83);
    assert!(named.windows(16).any(|w| w == b"signatureChainId"));
    assert!(named.windows(10).any(|w| w == b"signatures"));
    assert!(named.windows(7).any(|w| w == b"payload"));
    assert!(named.windows(12).any(|w| w == b"multiSigUser"));
    assert!(named.windows(11).any(|w| w == b"outerSigner"));
    assert!(named.windows(6).any(|w| w == b"action"));
    // Unnamed MultiSig is a 3-element fixarray (0x93).
    assert_eq!(unnamed[0], 0x93);
    assert!(!alt_out.is_empty());
}
