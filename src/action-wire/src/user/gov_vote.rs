//! Node #115 tag 0xb8, multisig method 0x44f5790 and its dispatcher.
use super::{
    error_display, ActionContext, Address, MultiSigPayload, UserAction, UserSignedAction,
    UserSigningError,
};

/// Initialized fields only. The error word is opaque and has no pointer
/// semantics here. A projected signer does not establish authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovVoteProjection {
    #[non_exhaustive]
    Guard(UserSigningError),
    RecoveryFailed([u8; 8]),
    Signer(Address),
}

impl UserSignedAction<'_> {
    /// Project the native multisig record into a supplied model of 0x46e5ab0.
    /// Other actions return None. Only admitted votes invoke the callback.
    /// The caller may capture the opaque seventh argument in the closure.
    /// This does not compute a digest or authenticate the supplied reply.
    pub fn project_gov_vote_multisig(
        &self,
        context: &ActionContext,
        payload: MultiSigPayload,
        helper: impl FnOnce(&[u8; 114]) -> [u8; 21],
    ) -> Option<GovVoteProjection> {
        let UserAction::GovVote { id, choice, nonce } = self.action else {
            return None;
        };
        if let Err(error) = self.check_context(context) {
            return Some(GovVoteProjection::Guard(error));
        }

        let mut record = [0; 114];
        record[..32].copy_from_slice(&self.signature_chain_id_le);
        record[32..64].copy_from_slice(&id);
        record[64..72].copy_from_slice(&nonce.to_le_bytes());
        record[72..92].copy_from_slice(&payload.payload_multi_sig_user);
        record[92..112].copy_from_slice(&payload.outer_signer);
        record[112] = self.chain as u8;
        record[113] = choice as u8;

        let reply = helper(&record);
        // 0x44f5858 tests equality with 1, not the low bit.
        Some(if reply[0] == 1 {
            GovVoteProjection::RecoveryFailed(reply[8..16].try_into().unwrap())
        } else {
            GovVoteProjection::Signer(reply[1..].try_into().unwrap())
        })
    }
}

impl GovVoteProjection {
    pub const fn tag(self) -> u16 {
        match self {
            Self::Guard(error) => error.tag(),
            Self::RecoveryFailed(_) => error_display::TAG_RECOVERY_FAILED,
            Self::Signer(_) => error_display::ACTION_SUCCESS_TAG,
        }
    }

    fn write_common(self, out: &mut [u8]) {
        out[..2].copy_from_slice(&self.tag().to_le_bytes());
        if let Self::RecoveryFailed(word) = self {
            out[8..16].copy_from_slice(&word);
        }
    }

    /// Method output prefix. Leave inactive bytes untouched.
    pub fn write_method(self, out: &mut [u8; 23]) {
        self.write_common(out);
        if let Self::Signer(address) = self {
            out[2] = 1;
            out[3..].copy_from_slice(&address);
        }
    }

    /// Dispatcher output prefix. On success 0x3703e90 consumes the marker.
    /// Only initialized error fields are modeled, excluding scratch padding.
    pub fn write_dispatch(self, out: &mut [u8; 22]) {
        self.write_common(out);
        if let Self::Signer(address) = self {
            out[2..].copy_from_slice(&address);
        }
    }
}
