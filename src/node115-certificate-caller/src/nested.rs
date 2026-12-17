//! Result stores from 0x595fd20 and 0x595f880, on initialized images only.
use node115_nested_certificate_decision::{Output, Rejection, Verdict};

/// Initial bytes of two distinct native stack records. Neither aliases the
/// signed caller's destination. Padding is opaque, never assumed to be zero.
#[derive(Clone, Copy)]
pub struct NestedScratch {
    /// Decision rsp+0x78.
    pub mismatch: [u8; 72],
    /// Verifier rsp, reused for stake lookup and signer collection.
    pub lookup: [u8; 72],
}

impl NestedScratch {
    /// Returns None for the diagnostic path without committing a result.
    pub fn write(self, out: &mut [u8; 72], decision: &Output<Verdict>) -> Option<u8> {
        let tag = decision.tag()?;
        match decision {
            Output::Mismatch { cert, ctx } => {
                *out = self.mismatch;
                for (slot, word) in out[8..40].chunks_exact_mut(8).zip(cert.iter().chain(ctx)) {
                    slot.copy_from_slice(&word.to_le_bytes());
                }
            }
            Output::OutOfOrder { f30, f38, f40 } => {
                for (slot, word) in out[8..32].chunks_exact_mut(8).zip([f30, f38, f40]) {
                    slot.copy_from_slice(&word.to_le_bytes());
                }
            }
            Output::Forwarded(Verdict::Rejected(Rejection::NoStakeSet { round })) => {
                *out = self.lookup;
                out[8..16].copy_from_slice(&round.to_le_bytes());
            }
            Output::Forwarded(Verdict::Rejected(Rejection::UnknownSigner { address })) => {
                *out = self.lookup;
                // Also covers the provider's preceding pointer at +8.
                out[1..21].copy_from_slice(address);
            }
            Output::Behind
            | Output::Unequal
            | Output::Continue
            | Output::Forwarded(
                Verdict::Accepted
                | Verdict::Rejected(Rejection::QuorumNotReached | Rejection::BadSignature),
            ) => {}
            Output::Diverges { .. } => return None,
        }
        out[0] = tag;
        Some(tag)
    }
}
