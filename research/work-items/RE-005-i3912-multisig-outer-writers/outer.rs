// RE-005 #3912. The Action variants used to give the dispatcher its own
// codegen unit come from the earlier tagged harness. Only MultiSig and noop
// participate in the differential test.
#![forbid(unsafe_code)]

use ethers_core::types::{H160, U256};
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod signature {
    use super::*;

    #[derive(Clone, Copy, Serialize)]
    pub struct Signature {
        pub r: U256,
        pub s: U256,
        pub v: u8,
    }
}

#[cfg(collection)]
pub mod multi_sig {
    use super::action::Action;
    use super::*;
    include!("payload.rs");
}

pub mod action {
    #[cfg(collection)]
    use super::multi_sig::MultiSigAction;
    use super::*;
    #[cfg(not(collection))]
    include!("payload.rs");

    #[derive(Serialize)]
    pub struct NoopAction;

    include!(env!("VARIANTS"));
}

use action::*;
#[cfg(collection)]
use multi_sig::*;
use signature::Signature;

#[inline(never)]
fn encode_named(a: &Action<'_>) -> Vec<u8> {
    rmp_serde::to_vec_named(a).unwrap()
}

#[inline(never)]
fn encode_unnamed(a: &Action<'_>) -> Vec<u8> {
    rmp_serde::to_vec(a).unwrap()
}

fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<MultiSigAction<'_>>(), 104);
    assert_eq!(offset_of!(MultiSigAction<'_>, signatures), 0);
    assert_eq!(offset_of!(MultiSigAction<'_>, payload), 24);
    assert_eq!(offset_of!(MultiSigAction<'_>, signature_chain_id), 72);

    let inner = Action::Noop(NoopAction);
    let mut cases = 0;
    for line in include_str!("../RE-005-i3912-multisig-rmp-link/wrappers.tsv")
        .lines()
        .skip(1)
    {
        let [named, count, expected, _]: [&str; 4] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let signatures = (0..count.parse::<u8>().unwrap())
            .map(|i| Signature {
                r: U256::from_little_endian(&std::array::from_fn::<_, 32, _>(|j| j as u8)),
                s: U256::from_little_endian(&std::array::from_fn::<_, 32, _>(|j| 32 + j as u8)),
                v: 127 + i,
            })
            .collect();
        #[cfg(collection)]
        let signatures = UnvalidatedCollection(signatures);
        let a = Action::MultiSig(MultiSigAction {
            signature_chain_id: U256::from_little_endian(&std::array::from_fn::<_, 32, _>(|j| {
                j as u8
            })),
            signatures,
            payload: MultiSigPayload {
                multi_sig_user: Address(H160(std::array::from_fn(|i| i as u8))),
                outer_signer: H160(std::array::from_fn(|i| 20 + i as u8)),
                action: &inner,
            },
        });
        let encoded = match named {
            "1" => encode_named(black_box(&a)),
            "0" => encode_unnamed(black_box(&a)),
            _ => unreachable!(),
        };
        let bytes: Vec<u8> = (0..expected.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&expected[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(encoded, bytes);
        cases += 1;
    }
    assert_eq!(cases, 10);
    println!("10 tagged wire vectors passed");
}
