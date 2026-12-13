//! Node #115 public key recovery for dispatch votes and withdrawals at 0x1536a90.
use crate::nested_certificate::{primitives::NodePrimitives, recover};
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, Secp256k1, VerifyOnly};
/// Verification-only context. The existing recovery wrapper handles scalar
/// byte reversal, v normalization and the final address projection.
pub struct RecoveryContext(Secp256k1<VerifyOnly>);

impl recover::Secp256k1 for RecoveryContext {
    fn recover(
        &self,
        r: &[u8; 32],
        s: &[u8; 32],
        recovery_id: u8,
        digest: &[u8; 32],
    ) -> Option<[u8; 64]> {
        let mut compact = [0; 64];
        compact[..32].copy_from_slice(r);
        compact[32..].copy_from_slice(s);
        let id = RecoveryId::from_i32(i32::from(recovery_id)).ok()?;
        let signature = RecoverableSignature::from_compact(&compact, id).ok()?;
        let key = self
            .0
            .recover_ecdsa(&Message::from_digest(*digest), &signature)
            .ok()?;
        let mut xy = [0; 64];
        xy.copy_from_slice(&key.serialize_uncompressed()[1..]);
        Some(xy)
    }
}

/// Reuse this context across block admission, votes, nested QCs and TCs.
pub fn verification_primitives() -> NodePrimitives<RecoveryContext> {
    NodePrimitives {
        curve: RecoveryContext(Secp256k1::verification_only()),
    }
}
