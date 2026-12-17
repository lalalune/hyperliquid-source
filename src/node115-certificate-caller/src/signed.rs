//! Signed block front end at 0x57e8970. State is an opaque descriptor word.
use node115_nested_certificate_decision::{
    sigmap::{Address, Signature},
    stake::StakeMap,
};

/// Boundaries of the signed front end. Provider errors include the full
/// scratch record. Rules write directly into the supplied destination.
pub trait SignedGates {
    type RecoveryError;
    fn stakes(&self, state: u64, round: u64) -> Result<&StakeMap, [u8; 72]>;
    fn digest_zero(&self, block: &[u8; 0x178]) -> [u8; 32];
    fn recover(
        &self,
        signature: &Signature,
        digest: [u8; 32],
    ) -> Result<Address, Self::RecoveryError>;
    fn rules(&self, out: &mut [u8; 72], block: &[u8; 0x178], state: u64);
}

/// The initial contents of out model the caller's initialized scratch.
/// A local signer failure preserves bytes 1..72, even on recovery error.
pub fn replay_signed(
    out: &mut [u8; 72],
    block: &[u8; 0x178],
    state: u64,
    gates: &impl SignedGates,
) {
    const ABSENT: u64 = (1 << 63) + 1;
    let word = |at: usize| u64::from_le_bytes(block[at..at + 8].try_into().unwrap());
    let certificate = if word(0x18) == ABSENT {
        0x20
    } else if word(0xa8) == ABSENT {
        0x18
    } else {
        0xa8
    };
    let map = match gates.stakes(state, word(certificate + 0x40)) {
        Ok(map) => map,
        Err(error) => {
            *out = error;
            return;
        }
    };
    let proposer: &Address = block[0x11c..0x130].try_into().unwrap();
    if map.contains(proposer) {
        let signature = &block[0x130..0x171];
        let digest = gates.digest_zero(block);
        if gates
            .recover(signature.try_into().unwrap(), digest)
            .ok()
            .as_ref()
            == Some(proposer)
        {
            gates.rules(out, block, state);
            return;
        }
    }
    out[0] = 1;
}
