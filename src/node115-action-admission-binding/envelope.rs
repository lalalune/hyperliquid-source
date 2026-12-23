use node115_action_admission_binding::{
    ACTIONS, AdmissionClass, OutsideRecoveredDomain, from_internal_word,
};

/// First branch outcomes of the envelope consumer at #115 0x2d3cc30.
/// Continuing only reaches the account lookup. It confers no authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeRoute {
    OtherAction,
    RejectInnerAction, // output tag 0x121
    SignerMismatch,    // output tag 0x12b
    LookupAccount,
}

/// Apply the MultiSig prefix to projected fields of an in-memory envelope.
/// The caller supplies the compared address, without any recovery here.
/// Only the two nesting comparisons use the low 32 bits. The subsequent
/// class getter reads the full word and our recovered domain ends at 0xe1.
pub fn envelope_route(
    outer_tag: u32,
    inner_word: u64,
    declared_signer: &[u8; 20],
    compared_signer: &[u8; 20],
) -> Result<EnvelopeRoute, OutsideRecoveredDomain> {
    use EnvelopeRoute::*;

    const MULTI_SIG: u32 = ACTIONS[52].nominal_tag() as u32;
    if outer_tag != MULTI_SIG {
        return Ok(OtherAction);
    }
    if inner_word as u32 == MULTI_SIG {
        return Ok(RejectInnerAction);
    }
    if declared_signer != compared_signer {
        return Ok(SignerMismatch);
    }
    match from_internal_word(inner_word)?.action.admission {
        AdmissionClass::AnySigner | AdmissionClass::ResolveKnownUser => Ok(LookupAccount),
        _ => Ok(RejectInnerAction),
    }
}
