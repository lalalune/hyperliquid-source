//! Full signed action records at 0x59230d0 and 0x5923510. The embedded
//! action is the signing body. The outer record also carries the signature.
use super::{ChainSelector, DataMode, NamedAction, UserSigningError};
use crate::{recover, ActionContext, Address};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedAction<'a> {
    /// r and s in native little-endian order, then v. Padding is excluded.
    pub signature: [u8; 65],
    pub vault_address: Option<Address>,
    /// One already serialized action, in the selected struct and data mode.
    pub action: &'a [u8],
    pub is_frontend: bool,
    pub nonce: u64,
    pub expires_after: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedActionError {
    UnsupportedBody,
    Signing(UserSigningError),
}

impl SignedAction<'_> {
    /// 0x3713360 builds the signing suffix from expiry, nonce and vault.
    /// The chain comes from the caller. The frontend flag stays outside it.
    pub fn context(&self, chain: ChainSelector) -> ActionContext {
        ActionContext {
            chain,
            nonce: self.nonce,
            vault_address: self.vault_address,
            expires_after: self.expires_after,
        }
    }

    /// Recover from a typed array or map. The data flag is independent of
    /// the container mode. A multisig result still needs account checks.
    pub fn recover_signer(
        &self,
        chain: ChainSelector,
        curve: &impl recover::Secp256k1,
        data: DataMode,
        scratch: &mut [u8],
    ) -> Result<Address, SignedActionError> {
        let map = self
            .signing_body(data, scratch)
            .ok_or(SignedActionError::UnsupportedBody)?;
        SignedAction {
            action: &map,
            ..*self
        }
        .recover_named_signer(chain, curve)
    }

    /// For a named binary signing body. As with NamedAction, ordinary L1
    /// payloads must already be serialized in the node's signing form.
    /// A MultiSig result is the outer signer, before account checks.
    pub fn recover_named_signer(
        &self,
        chain: ChainSelector,
        curve: &impl recover::Secp256k1,
    ) -> Result<Address, SignedActionError> {
        let body = NamedAction::parse(self.action).ok_or(SignedActionError::UnsupportedBody)?;
        body.recover_signer(&self.context(chain), curve, &self.signature, None)
            .map_err(SignedActionError::Signing)
    }

    /// 0x3713300 appends one result per record in order. A guard or recovery
    /// error on one element does not discard results for later elements.
    pub fn recover_named_batch(
        actions: &[Self],
        chain: ChainSelector,
        curve: &impl recover::Secp256k1,
    ) -> Vec<Result<Address, SignedActionError>> {
        actions
            .iter()
            .map(|a| a.recover_named_signer(chain, curve))
            .collect()
    }
}
