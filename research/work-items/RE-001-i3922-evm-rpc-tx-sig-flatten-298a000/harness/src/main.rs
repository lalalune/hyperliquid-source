//! `#![forbid(unsafe_code)]` reconstruction (origin: see README) of node #115 FDE
//! `0x298a000..0x298a142` (`322 B`, FDE index `33904`, FDE VA `0xd72c88`,
//! `CIE 0xca6ed8`, `LSDA = None`, part of #3922 `evm-rpc`, cross-referenced
//! with #3918 `evm` and #3924 `action-dispatch`).
//!
//! Models the Ethereum RPC signed-transaction JSON map serializer called
//! directly from `0x22d9f92` (`+0x1f2` in FDE `17216`, `0x22d9da0..0x22da78f`):
//! - Serializes the inner transaction fields via `0x2961fa0`
//!   (`node115-p12-legacy-tx-json-2961fa0`), propagating any non-null error.
//! - Dereferences a `Cow<'_, Signature>` at `self+0xb8` using Rust's `bool`
//!   niche tag at `self+0xf8` (`== 2` loads `&Signature` from `[self+0xb8]`;
//!   `0`/`1` takes inline `&self+0xb8`).
//! - Materializes `(y_parity: Some(v), v: Some(v), r: U256, s: U256)` on the
//!   stack (`0x60 B` at `[rsp+0x18..+0x78]`, `parity = odd_y_parity as u64`),
//!   and emits `"r"` (`.rodata 0x5ea95f`), `"s"` (`.rodata 0x5ea960`) via
//!   `0x25b3530` (`node115-i3924-eth-rpc-json-25b3530`), `"yParity"`
//!   (`.rodata 0x5ea958`), `"v"` (`.rodata 0x5eabb3`) via `0x250efb0`
//!   (`node115-i3924-eth-rpc-json-250efb0`), and `"hash"` (`.rodata 0x459eb4`,
//!   `&self+0x90`) via `0x2595d80` (`node115-i3922-server-macro-2595d80`).
//!
//! All crate, type, field, and function names are descriptive placeholders
//! grounded in observed offsets, constants, and call edges, not recovered
//! private identifiers.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::hint::black_box;
use std::num::NonZeroUsize;

pub type ErrBox = NonZeroUsize;
pub type SerResult = Result<(), ErrBox>;

/// Opaque JSON map serializer handle passed in `rsi` and stored at `[rsp+0x8]`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct MapSer(pub usize);

/// Flattened map serializer wrapper holding `&mut MapSer` at `[rsp+0x10]`.
#[repr(transparent)]
pub struct FlatMapSer<'a>(pub &'a mut MapSer);

/// 256-bit unsigned integer (`[u64; 4]`, 32 B, 8-byte aligned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct U256(pub [u64; 4]);

/// 65-byte semantic ECDSA signature padded to 72 B (`align 8`), with `bool`
/// parity at `+0x40` enabling Rust's niche discriminant `2` for `Cow::Borrowed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub odd_y_parity: bool,
}

/// 96-byte (`0x60 B`) stack-materialized RPC signature view (`[rsp+0x18..0x78]`).
#[repr(C)]
pub struct RpcSignature {
    pub y_parity: Option<u64>,
    pub v: Option<u64>,
    pub r: U256,
    pub s: U256,
}

/// Signed transaction envelope layout (`hash` at `+0x90`, `Cow<Signature>` at
/// `+0xb8`, niche tag byte at `+0xf8`).
#[repr(C)]
pub struct SignedTxEnvelope<'a> {
    pub inner_pad: [u64; 18],
    pub hash: [u8; 32],
    pub extra: u64,
    pub sig: Cow<'a, Signature>,
}

#[inline(never)]
fn opaque_result() -> SerResult {
    match NonZeroUsize::new(black_box(0usize)) {
        None => Ok(()),
        Some(err) => Err(err),
    }
}

/// Models direct callee `0x2961fa0` (`node115-p12-legacy-tx-json-2961fa0`).
#[inline(never)]
pub fn ser_inner(_tx: &SignedTxEnvelope<'_>, _ser: &mut MapSer) -> SerResult {
    black_box((_tx as *const _, _ser as *mut _));
    opaque_result()
}

/// Models direct callee `0x25b3530` (`node115-i3924-eth-rpc-json-25b3530`).
#[inline(never)]
pub fn ser_u256(_ser: MapSer, _k: &str, _v: &U256) -> SerResult {
    black_box((_ser.0, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x250efb0` (`node115-i3924-eth-rpc-json-250efb0`).
#[inline(never)]
pub fn ser_opt_u64(_ser: &mut FlatMapSer<'_>, _k: &str, _v: &Option<u64>) -> SerResult {
    black_box((_ser as *mut _, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x2595d80` (`node115-i3922-server-macro-2595d80`).
#[inline(never)]
pub fn ser_b256(_ser: MapSer, _k: &str, _v: &[u8; 32]) -> SerResult {
    black_box((_ser.0, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

#[inline(always)]
fn serialize_rpc_sig(sig: &RpcSignature, flat: &mut FlatMapSer<'_>) -> SerResult {
    ser_u256(*flat.0, "r", &sig.r)?;
    ser_u256(*flat.0, "s", &sig.s)?;
    ser_opt_u64(flat, "yParity", &sig.y_parity)?;
    ser_opt_u64(flat, "v", &sig.v)
}

/// Reconstructed node #115 FDE `0x298a000..0x298a142` (`322 B`).
#[inline(never)]
pub fn serialize_signed_tx(tx: &SignedTxEnvelope<'_>, mut ser: MapSer) -> SerResult {
    ser_inner(tx, &mut ser)?;
    let sig: &Signature = &tx.sig;
    let parity = sig.odd_y_parity as u64;
    let rpc_sig = RpcSignature {
        s: sig.s,
        r: sig.r,
        y_parity: Some(parity),
        v: Some(parity),
    };
    let mut flat = FlatMapSer(&mut ser);
    serialize_rpc_sig(&rpc_sig, &mut flat)?;
    let hash = &tx.hash;
    ser_b256(ser, "hash", hash)
}

fn main() {
    black_box(serialize_signed_tx as *const ());
    black_box(ser_inner as *const ());
    black_box(ser_u256 as *const ());
    black_box(ser_opt_u64 as *const ());
    black_box(ser_b256 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn native_layouts_match_observed_sizes_and_offsets() {
        assert_eq!(size_of::<U256>(), 0x20);
        assert_eq!(align_of::<U256>(), 8);
        assert_eq!(size_of::<Signature>(), 0x48);
        assert_eq!(align_of::<Signature>(), 8);
        assert_eq!(offset_of!(Signature, r), 0x00);
        assert_eq!(offset_of!(Signature, s), 0x20);
        assert_eq!(offset_of!(Signature, odd_y_parity), 0x40);
        assert_eq!(size_of::<Cow<'_, Signature>>(), 0x48);
        assert_eq!(offset_of!(SignedTxEnvelope<'_>, hash), 0x90);
        assert_eq!(offset_of!(SignedTxEnvelope<'_>, sig), 0xb8);
        assert_eq!(size_of::<RpcSignature>(), 0x60);
        assert_eq!(offset_of!(RpcSignature, y_parity), 0x00);
        assert_eq!(offset_of!(RpcSignature, v), 0x10);
        assert_eq!(offset_of!(RpcSignature, r), 0x20);
        assert_eq!(offset_of!(RpcSignature, s), 0x40);
    }

    #[test]
    fn owned_signature_path_succeeds_for_both_parities() {
        for parity in [false, true] {
            let sig = Signature {
                r: U256([1, 2, 3, 4]),
                s: U256([5, 6, 7, 8]),
                odd_y_parity: parity,
            };
            let env = SignedTxEnvelope {
                inner_pad: [0; 18],
                hash: [0xAB; 32],
                extra: 0,
                sig: Cow::Owned(sig),
            };
            assert_eq!(serialize_signed_tx(&env, MapSer(0x1234)), Ok(()));
            assert_eq!((*env.sig).odd_y_parity as u64, u64::from(parity));
        }
    }

    #[test]
    fn borrowed_signature_niche_path_matches_owned() {
        let sig = Signature {
            r: U256([0x11, 0x22, 0x33, 0x44]),
            s: U256([0x55, 0x66, 0x77, 0x88]),
            odd_y_parity: true,
        };
        let env = SignedTxEnvelope {
            inner_pad: [0; 18],
            hash: [0xCD; 32],
            extra: 0,
            sig: Cow::Borrowed(&sig),
        };
        assert_eq!(serialize_signed_tx(&env, MapSer(0x5678)), Ok(()));
        assert_eq!(&*env.sig, &sig);
    }

    #[test]
    fn rpc_signature_duplicates_parity_into_y_parity_and_v() {
        let sig = Signature {
            r: U256([10, 20, 30, 40]),
            s: U256([50, 60, 70, 80]),
            odd_y_parity: true,
        };
        let p = sig.odd_y_parity as u64;
        let rpc = RpcSignature {
            s: sig.s,
            r: sig.r,
            y_parity: Some(p),
            v: Some(p),
        };
        assert_eq!(rpc.y_parity, Some(1));
        assert_eq!(rpc.v, Some(1));
        assert_eq!(rpc.r, sig.r);
        assert_eq!(rpc.s, sig.s);
    }

    #[test]
    fn ser_result_uses_null_pointer_optimization_for_ok() {
        assert_eq!(size_of::<SerResult>(), size_of::<usize>());
        assert!(opaque_result().is_ok());
        let err: SerResult = Err(NonZeroUsize::MIN);
        assert!(err.is_err());
    }
}
