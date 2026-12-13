//! MultiSig prechecks at 0x4d90ee0 and 0x4d915c0. The outer recovery
//! and the separate per-signature payload route sign different messages.
use super::{recover, ActionContext, Address, Body, NamedAction, Reader, UserSigningError};
use node115_action_admission_binding::{from_index, AdmissionClass};
use std::collections::BTreeSet;

/// Snapshot of the selected account. The threshold is read as a u64.
/// Validating changes to this policy belongs to account registration.
#[derive(Clone, Copy, Debug)]
pub struct MultiSigAccount<'a> {
    pub authorized: &'a [Address],
    pub threshold: u64,
}

/// All three lookups must use the same precheck state. The known-user
/// resolver can map an agent to a different address or report error 0x5b.
pub trait MultiSigState {
    fn account(&self, multi_sig_user: Address) -> Option<MultiSigAccount<'_>>;
    fn is_l1_user(&self, signer: Address) -> bool;
    fn resolve_known_user(&self, signer: Address) -> Option<Address>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultiSigError {
    ExpectedMultiSig,
    InvalidBody,
    UnsupportedAction,
    InvalidOuterSigner,
    InvalidAccount,
    OuterSignerNotL1,
    UnknownUser,
    InvalidLength,
    InvalidInnerSigner,
    ThresholdNotMet,
    Signing(UserSigningError),
}

impl MultiSigError {
    /// Only errors observed after successful decoding have native tags here.
    pub const fn tag(self) -> Option<u16> {
        Some(match self {
            Self::ExpectedMultiSig | Self::InvalidBody => return None,
            Self::UnsupportedAction => 0x121,
            Self::InvalidOuterSigner => 0x12b,
            Self::InvalidAccount => 0x123,
            Self::OuterSignerNotL1 => 0x12c,
            Self::UnknownUser => 0x5b,
            Self::InvalidLength => 0x158,
            Self::InvalidInnerSigner => 0x12d,
            Self::ThresholdNotMet => 0x125,
            Self::Signing(e) => e.tag(),
        })
    }
}

impl NamedAction<'_> {
    /// Recover the outer signature, check the selected account, then verify
    /// every payload signature. Returns the MultiSig user for the next gate.
    /// This does not apply replay, expiry-time or execution checks.
    pub fn verify_multi_sig(
        &self,
        context: &ActionContext,
        curve: &impl recover::Secp256k1,
        outer_signature: &[u8; 65],
        state: &impl MultiSigState,
    ) -> Result<Address, MultiSigError> {
        if !matches!(self.body, Body::MultiSig { .. }) {
            return Err(MultiSigError::ExpectedMultiSig);
        }
        let signer = self
            .recover_signer(context, curve, outer_signature, None)
            .map_err(MultiSigError::Signing)?;
        self.check_multi_sig_payload(context, curve, signer, state)
    }

    /// The supplied signer must already have been authenticated against this
    /// exact outer body and context. Use [Self::verify_multi_sig] for raw input.
    pub fn check_multi_sig_payload(
        &self,
        context: &ActionContext,
        curve: &impl recover::Secp256k1,
        authenticated_signer: Address,
        state: &impl MultiSigState,
    ) -> Result<Address, MultiSigError> {
        use MultiSigError::*;
        let Body::MultiSig {
            payload,
            signatures,
            count,
            inner,
            ..
        } = self.body
        else {
            return Err(ExpectedMultiSig);
        };
        let action = NamedAction::parse(inner).ok_or(InvalidBody)?;
        let index = action.variant.index;
        if index == 52 {
            return Err(UnsupportedAction);
        }
        if payload.outer_signer != authenticated_signer {
            return Err(InvalidOuterSigner);
        }
        let class = from_index(index as u64).ok_or(InvalidBody)?.admission;
        if !matches!(
            class,
            AdmissionClass::AnySigner | AdmissionClass::ResolveKnownUser
        ) {
            return Err(UnsupportedAction);
        }
        let account = state
            .account(payload.payload_multi_sig_user)
            .ok_or(InvalidAccount)?;
        if !state.is_l1_user(authenticated_signer) {
            return Err(OuterSignerNotL1);
        }
        let outer = match class {
            AdmissionClass::ResolveKnownUser => state
                .resolve_known_user(authenticated_signer)
                .ok_or(UnknownUser)?,
            _ => authenticated_signer,
        };
        if !account.authorized.contains(&outer) {
            return Err(InvalidOuterSigner);
        }
        if count > 10 {
            return Err(InvalidLength);
        }

        // The outer signer is not inserted. Only recovered payload addresses
        // count, and later signatures can still invalidate an apparent quorum.
        let mut unique = BTreeSet::new();
        if count != 0 {
            let digest = action
                .signing_digest(context, Some(payload))
                .map_err(Signing)?;
            let mut r = Reader::named(signatures);
            for _ in 0..count {
                let signature = r.signature().ok_or(InvalidBody)?;
                let signer = recover::recover_address(curve, &signature, &digest)
                    .map_err(|e| Signing(UserSigningError::Recovery(e)))?;
                if !account.authorized.contains(&signer) {
                    return Err(InvalidInnerSigner);
                }
                unique.insert(signer);
            }
        }
        if (unique.len() as u64) < account.threshold {
            return Err(ThresholdNotMet);
        }
        Ok(payload.payload_multi_sig_user)
    }
}
