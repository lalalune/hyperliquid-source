//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x2989610..0x298987f` (`623 B`, FDE index `33901`, FDE VA `0xd72be0`,
//! `CIE 0xca6ed8`, `LSDA = None`, part of #3922 `evm-rpc`, cross-referenced
//! with #3918 `evm` and #3924 `action-dispatch`).
//!
//! Models the Ethereum RPC signed EIP-7702 (`"type": "0x4"`) transaction JSON
//! map serializer called directly from `0x22da1aa` (`+0x40a` in FDE `17216`,
//! `0x22d9da0..0x22da78f`, `2,543 B`):
//! - Begins the JSON map with `None` length hint via `0x260fbd0`
//!   (`node115-harness-units-b-260fbd0`), returning early on `Err(ErrBox)`.
//! - Dereferences `Cow<'_, TxEip7702>` at `self+0x00` using Rust's `Vec`
//!   capacity high-bit niche (`cap == isize::MIN`) on `authorization_list` at
//!   `self+0x90` (`cmp rax, [rbx+0x90]; jno`).
//! - Emits 10 transaction fields with early-return error propagation:
//!   `"chainId"` (`+0x60`), `"nonce"` (`+0x68`), `"gas"` (`+0x70`),
//!   `"maxFeePerGas"` (`+0x40`), `"maxPriorityFeePerGas"` (`+0x50`),
//!   `"to"` (`+0xa8`), `"value"` (`+0x00`), `"accessList"` (`+0x78`),
//!   `"authorizationList"` (`+0x90`), and `"input"` (`+0x20`).
//! - Dereferences `Cow<'_, Signature>` at `self+0xe8` via Rust's `bool` niche
//!   tag at `self+0x128 == 2`, materializes `RpcSignature` (`0x60 B` at
//!   `[rsp+0x18..+0x78]`), calls `0x22de4b0` (`node115-harness-rematch-06-22de4b0`),
//!   and finally emits `"hash"` (`&self+0xc0`) via `0x2595d80`
//!   (`node115-i3922-server-macro-2595d80`).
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

/// Opaque JSON map serializer handle stored at `[rsp+0x8]`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct MapSer(pub usize);

/// Flattened map serializer wrapper holding `&mut MapSer` at `[rsp+0x10]`.
#[repr(transparent)]
pub struct FlatMapSer<'a>(pub &'a mut MapSer);

/// Quantity `u64` serializer reference wrapper materialized at `[rsp+0x18]`.
#[repr(transparent)]
pub struct QtyU64<'a>(pub &'a u64);

/// Quantity `u128` serializer reference wrapper materialized at `[rsp+0x18]`.
#[repr(transparent)]
pub struct QtyU128<'a>(pub &'a u128);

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

/// 192-byte (`0xc0 B`, `align 16`) EIP-7702 transaction payload layout matching
/// all observed field offsets and Rust's `Vec` capacity niche at `+0x90`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct TxEip7702 {
    pub value: U256,
    pub input: [u64; 4],
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub access_list: [u64; 3],
    pub authorization_list: Vec<u8>,
    pub to: [u8; 20],
}

/// Signed EIP-7702 transaction envelope (`tx` at `+0x00`, `hash` at `+0xc0`,
/// `Cow<Signature>` at `+0xe8`, signature niche byte at `+0x128`).
#[repr(C)]
pub struct SignedEip7702<'a> {
    pub tx: Cow<'a, TxEip7702>,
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

/// Models direct callee `0x260fbd0` (`node115-harness-units-b-260fbd0`).
#[inline(never)]
pub fn begin_map(_ser: usize, _len: Option<usize>) -> Result<MapSer, ErrBox> {
    black_box((_ser, _len));
    match NonZeroUsize::new(black_box(0usize)) {
        None => Ok(MapSer(black_box(1usize))),
        Some(err) => Err(err),
    }
}

/// Models direct callee `0x250e2a0` (`node115-i3924-eth-rpc-json-250e2a0`).
#[inline(never)]
pub fn ser_qty_u64(_ser: &FlatMapSer<'_>, _k: &str, _v: &QtyU64<'_>) -> SerResult {
    black_box((_ser as *const _, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x250e8f0` (`node115-i3924-eth-rpc-json-250e8f0`).
#[inline(never)]
pub fn ser_qty_u128(_ser: &FlatMapSer<'_>, _k: &str, _v: &QtyU128<'_>) -> SerResult {
    black_box((_ser as *const _, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x25b65a0` (`node115-i3929-hcw1-25b65a0`).
#[inline(never)]
pub fn ser_to_addr(_ser: MapSer, _k: &str, _v: &[u8; 20]) -> SerResult {
    black_box((_ser.0, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x25b3530` (`node115-i3924-eth-rpc-json-25b3530`).
#[inline(never)]
pub fn ser_u256(_ser: MapSer, _k: &str, _v: &U256) -> SerResult {
    black_box((_ser.0, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x262d7e0` (`node115-i3929-hse3-262d7e0`).
#[inline(never)]
pub fn ser_access_list(_ser: MapSer, _k: &str, _v: &[u64; 3]) -> SerResult {
    black_box((_ser.0, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x250ea60` (`node115-i3924-eth-rpc-json-250ea60`).
#[inline(never)]
pub fn ser_auth_list(_ser: &FlatMapSer<'_>, _k: &str, _v: &Vec<u8>) -> SerResult {
    black_box((_ser as *const _, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x25a2fc0` (`node115-i3924-eth-rpc-json-25a2fc0`).
#[inline(never)]
pub fn ser_input(_ser: MapSer, _k: &str, _v: &[u64; 4]) -> SerResult {
    black_box((_ser.0, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Models direct callee `0x22de4b0` (`node115-harness-rematch-06-22de4b0`).
#[inline(never)]
pub fn ser_rpc_sig(_sig: &RpcSignature, _ser: &mut MapSer) -> SerResult {
    black_box((_sig as *const _, _ser as *mut _));
    opaque_result()
}

/// Models direct callee `0x2595d80` (`node115-i3922-server-macro-2595d80`).
#[inline(never)]
pub fn ser_b256(_ser: MapSer, _k: &str, _v: &[u8; 32]) -> SerResult {
    black_box((_ser.0, _k.as_ptr(), _k.len(), _v as *const _));
    opaque_result()
}

/// Reconstructed node #115 FDE `0x2989610..0x298987f` (`623 B`).
#[inline(never)]
pub fn serialize_eip7702_tx(env: &SignedEip7702<'_>, ser_in: usize) -> SerResult {
    let mut map_ser = begin_map(ser_in, None)?;
    let tx: &TxEip7702 = &env.tx;
    let flat = FlatMapSer(&mut map_ser);
    ser_qty_u64(&flat, "chainId", &QtyU64(&tx.chain_id))?;
    ser_qty_u64(&flat, "nonce", &QtyU64(&tx.nonce))?;
    ser_qty_u64(&flat, "gas", &QtyU64(&tx.gas_limit))?;
    ser_qty_u128(&flat, "maxFeePerGas", &QtyU128(&tx.max_fee_per_gas))?;
    ser_qty_u128(
        &flat,
        "maxPriorityFeePerGas",
        &QtyU128(&tx.max_priority_fee_per_gas),
    )?;
    let to = &tx.to;
    ser_to_addr(*flat.0, "to", to)?;
    ser_u256(*flat.0, "value", &tx.value)?;
    let al = &tx.access_list;
    ser_access_list(*flat.0, "accessList", al)?;
    ser_auth_list(&flat, "authorizationList", &tx.authorization_list)?;
    let inp = &tx.input;
    ser_input(map_ser, "input", inp)?;
    let sig: &Signature = &env.sig;
    let parity = sig.odd_y_parity as u64;
    let rpc_sig = RpcSignature {
        s: sig.s,
        r: sig.r,
        y_parity: Some(parity),
        v: Some(parity),
    };
    ser_rpc_sig(&rpc_sig, &mut map_ser)?;
    let hash = &env.hash;
    ser_b256(map_ser, "hash", hash)
}

fn main() {
    black_box(serialize_eip7702_tx as *const ());
    black_box(begin_map as *const ());
    black_box(ser_qty_u64 as *const ());
    black_box(ser_qty_u128 as *const ());
    black_box(ser_to_addr as *const ());
    black_box(ser_u256 as *const ());
    black_box(ser_access_list as *const ());
    black_box(ser_auth_list as *const ());
    black_box(ser_input as *const ());
    black_box(ser_rpc_sig as *const ());
    black_box(ser_b256 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    fn sample_tx() -> TxEip7702 {
        TxEip7702 {
            value: U256([1, 2, 3, 4]),
            input: [0x10, 0x20, 0x30, 0x40],
            max_fee_per_gas: 50_000_000_000,
            max_priority_fee_per_gas: 2_000_000_000,
            chain_id: 999,
            nonce: 100,
            gas_limit: 50_000,
            access_list: [0, 0, 0],
            authorization_list: vec![7, 8, 9],
            to: [0x99; 20],
        }
    }

    fn sample_sig(parity: bool) -> Signature {
        Signature {
            r: U256([0x11, 0x22, 0x33, 0x44]),
            s: U256([0x55, 0x66, 0x77, 0x88]),
            odd_y_parity: parity,
        }
    }

    #[test]
    fn tx_and_envelope_layouts_match_observed_offsets() {
        assert_eq!(size_of::<TxEip7702>(), 0xc0);
        assert_eq!(align_of::<TxEip7702>(), 16);
        assert_eq!(size_of::<Cow<'_, TxEip7702>>(), 0xc0);
        assert_eq!(offset_of!(TxEip7702, value), 0x00);
        assert_eq!(offset_of!(TxEip7702, input), 0x20);
        assert_eq!(offset_of!(TxEip7702, max_fee_per_gas), 0x40);
        assert_eq!(offset_of!(TxEip7702, max_priority_fee_per_gas), 0x50);
        assert_eq!(offset_of!(TxEip7702, chain_id), 0x60);
        assert_eq!(offset_of!(TxEip7702, nonce), 0x68);
        assert_eq!(offset_of!(TxEip7702, gas_limit), 0x70);
        assert_eq!(offset_of!(TxEip7702, access_list), 0x78);
        assert_eq!(offset_of!(TxEip7702, authorization_list), 0x90);
        assert_eq!(offset_of!(TxEip7702, to), 0xa8);
        assert_eq!(offset_of!(SignedEip7702<'_>, tx), 0x00);
        assert_eq!(offset_of!(SignedEip7702<'_>, hash), 0xc0);
        assert_eq!(offset_of!(SignedEip7702<'_>, sig), 0xe8);
        assert_eq!(offset_of!(Signature, odd_y_parity), 0x40);
        assert_eq!(size_of::<RpcSignature>(), 0x60);
    }

    #[test]
    fn owned_tx_and_owned_signature_paths_succeed() {
        for parity in [false, true] {
            let env = SignedEip7702 {
                tx: Cow::Owned(sample_tx()),
                hash: [0xAB; 32],
                extra: 0,
                sig: Cow::Owned(sample_sig(parity)),
            };
            assert_eq!(serialize_eip7702_tx(&env, 0x1000), Ok(()));
            assert_eq!(env.tx.authorization_list, vec![7, 8, 9]);
            assert_eq!(env.sig.odd_y_parity, parity);
        }
    }

    #[test]
    fn borrowed_tx_and_borrowed_signature_niche_paths_succeed() {
        let tx = sample_tx();
        let sig = sample_sig(true);
        let env = SignedEip7702 {
            tx: Cow::Borrowed(&tx),
            hash: [0xCD; 32],
            extra: 0,
            sig: Cow::Borrowed(&sig),
        };
        assert_eq!(serialize_eip7702_tx(&env, 0x2000), Ok(()));
        assert_eq!(&*env.tx, &tx);
        assert_eq!(&*env.sig, &sig);
    }

    #[test]
    fn rpc_signature_duplicates_parity_into_y_parity_and_v() {
        let sig = sample_sig(true);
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
    fn begin_map_result_uses_two_word_tagged_representation() {
        assert_eq!(size_of::<Result<MapSer, ErrBox>>(), 2 * size_of::<usize>());
        assert_eq!(size_of::<SerResult>(), size_of::<usize>());
        assert!(begin_map(0, None).is_ok());
    }
}
