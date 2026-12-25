#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};

use primitive_types::{H160, H256, U256};
use sig::{recover_address, SigError, Signature};
use tiny_keccak::{Hasher, Keccak};

pub struct D1(pub String);
impl Drop for D1 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D2(pub Vec<u8>);
impl Drop for D2 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D3(pub Vec<u64>);
impl Drop for D3 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D4(pub Vec<String>);
impl Drop for D4 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D5(pub BTreeMap<u64, u64>);
impl Drop for D5 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D6(pub HashMap<u64, u64>);
impl Drop for D6 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D7(pub VecDeque<u64>);
impl Drop for D7 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D8(pub Box<u64>);
impl Drop for D8 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D9(pub Box<u128>);
impl Drop for D9 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }
pub struct D10(pub Box<[u8]>);
impl Drop for D10 { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&self.0); } }

/// Node #115 `L1Error` subset preserving discriminant tags verified in `Display::fmt` (`0x46ef710`):
/// - `0x7e`: `"Unable to recover signer."`
/// - `0x8a`: `"SignedAction input too short"`
/// - `0x8b`: `"Signed action bad length"`
/// - `Ok` tag (`0x1a2`) via `Last = 0x1a1`.
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    V1(D1) = 1,
    V2(D2) = 2,
    V3(D3) = 3,
    V4(D4) = 4,
    V5(D5) = 5,
    V6(D6) = 6,
    V7(D7) = 7,
    V8(D8) = 8,
    V9(D9) = 9,
    V10(D10) = 10,
    UnableToRecoverSigner(SigError) = 0x7e,
    SignedActionInputTooShort = 0x8a,
    SignedActionBadLength = 0x8b,
    Last = 0x1a1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User(pub H160);

#[inline]
fn keccak256(bytes: &[u8]) -> H256 {
    let mut output = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    hasher.finalize(&mut output);
    H256(output)
}

#[inline]
fn split_signed(data: &[u8]) -> Result<(&[u8], &[u8]), L1Error> {
    data.split_at_checked(data.len() - 65)
        .ok_or(L1Error::SignedActionBadLength)
}

/// Clean-room reconstruction of node #115 `action-wire` FDE `0x36ac200..0x36ac41c` (`540 B`):
/// validates minimum SignedAction wire length (`65 B` signature + `> 69 B` payload, i.e. `>= 135 B`),
/// splits `(payload, sig_bytes)`, parses big-endian `(r, s, v)`, hashes `payload` with Keccak-256,
/// and recovers the `User(H160)` signer.
#[inline(never)]
pub fn recover_signed_action_signer(data: &[u8]) -> Result<User, L1Error> {
    if data.len() < 65 || data.len() - 65 <= 69 {
        return Err(L1Error::SignedActionInputTooShort);
    }
    let (msg, sig_bytes) = split_signed(data)?;
    let sig = Signature {
        r: U256::from_big_endian(&sig_bytes[0..32]),
        s: U256::from_big_endian(&sig_bytes[32..64]),
        v: sig_bytes[64],
    };
    let hash = keccak256(msg);
    let addr = recover_address(&sig, hash).map_err(L1Error::UnableToRecoverSigner)?;
    Ok(User(addr))
}

#[inline(never)]
pub fn keep_drop_err1(e: L1Error) { std::hint::black_box(&e); drop(e); }
#[inline(never)]
pub fn keep_drop_err2(e: L1Error) { std::hint::black_box(&e); drop(e); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_inputs_up_to_134_bytes() {
        for len in [0usize, 1, 64, 65, 134] {
            let buf = vec![0xabu8; len];
            match recover_signed_action_signer(&buf) {
                Err(L1Error::SignedActionInputTooShort) => {}
                _ => panic!("expected SignedActionInputTooShort for len={len}"),
            }
        }
    }

    #[test]
    fn accepts_135_byte_boundary_and_parses_be_rsv_and_keccak256() {
        let mut buf = vec![0x11u8; 70];
        let mut r = [0u8; 32];
        r[31] = 0x42;
        let mut s = [0u8; 32];
        s[31] = 0x99;
        buf.extend_from_slice(&r);
        buf.extend_from_slice(&s);
        buf.push(27);
        assert_eq!(buf.len(), 135);

        let expected_hash = keccak256(&buf[..70]);
        let Ok(user) = recover_signed_action_signer(&buf) else { panic!("expected Ok on 135-byte boundary"); };
        assert_eq!(user.0.0[0], expected_hash.0[0]);
        assert_eq!(user.0.0[1], 27);
        assert_eq!(user.0.0[2], 0x42);
        assert_eq!(user.0.0[10], 0x99);
        assert_eq!(user.0.0[18], expected_hash.0[30]);
        assert_eq!(user.0.0[19], expected_hash.0[31]);
    }

    #[test]
    fn propagates_signer_recovery_error_variant_0x7e() {
        // Find a 70-byte message whose keccak256[0] == 0 so sig::recover_address returns Err(SigError(1)) when v == 0.
        let mut msg = vec![0u8; 70];
        let mut found = false;
        for i in 0u32..100_000 {
            msg[0..4].copy_from_slice(&i.to_le_bytes());
            if keccak256(&msg).0[0] == 0 {
                found = true;
                break;
            }
        }
        assert!(found);
        msg.extend_from_slice(&[0u8; 65]); // r=0, s=0, v=0
        match recover_signed_action_signer(&msg) {
            Err(L1Error::UnableToRecoverSigner(SigError(1))) => {}
            _ => panic!("expected UnableToRecoverSigner(SigError(1))"),
        }
    }

    #[test]
    fn layout_sizes_match_node115_abi() {
        assert_eq!(std::mem::size_of::<L1Error>(), 112);
        assert_eq!(std::mem::align_of::<L1Error>(), 16);
        assert_eq!(std::mem::size_of::<Result<User, L1Error>>(), 112);
        assert_eq!(std::mem::size_of::<Result<H160, SigError>>(), 24);
    }
}
