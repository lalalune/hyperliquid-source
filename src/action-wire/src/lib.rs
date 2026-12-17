//! Integrated node #115 action wire codecs, EIP-712 signing digests, and error display.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

#![forbid(unsafe_code)]

pub mod delay;
pub mod eip712;
pub mod error_display;
pub mod payload_recovery;
pub mod replay;
pub mod rmp_signable;
pub mod user;
pub mod variants;

pub use l1_shared::nonce_set;
pub use node115_action_any_reader as any_reader;
pub use node115_action_enum_variant_matchers as enum_variant_matchers;
pub use node115_action_msgpack_identifier as msgpack_identifier;
pub use node115_nested_certificate_decision::recover;
pub use node115_signed_action_four_field as signed_action_four_field;
pub use node115_usd_class_transfer as usd_class_transfer;
pub use node115_vault_address::keccak256;

/// Pinned SHA-256 digest of Linux x86-64 node #115 (`artifacts/node/115/hl-node`).
pub const TARGET_SHA256: &str = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301";

/// 20-byte Ethereum / Hyperliquid address.
pub type Address = [u8; 20];

/// Arguments shared by the standalone and payload action dispatchers. The
/// last three fields are the suffix at +0x10, +0x18/+0x19, and +0/+8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionContext {
    pub chain: eip712::ChainSelector,
    pub nonce: u64,
    pub vault_address: Option<Address>,
    pub expires_after: Option<u64>,
}

impl ActionContext {
    /// For an action admitted to the L1 MessagePack route (0x36aadf0).
    /// Signature scalars in the node record are little endian.
    pub fn recover_l1_signer<C: recover::Secp256k1>(
        &self,
        curve: &C,
        msgpack_action: &[u8],
        signature: &[u8; 65],
    ) -> Result<Address, recover::RecoverError> {
        let digest = rmp_signable::signing_digest(
            self.chain,
            msgpack_action,
            self.nonce,
            self.vault_address,
            self.expires_after,
        );
        recover::recover_address(curve, signature, &digest)
    }
}

/// Initial signing route selected by the two 92-way dispatchers. Individual
/// wrappers can still reject an action before invoking the curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningRoute {
    Agent,
    AgentSendAsset,
    User,
    SendMultiSig,
}

impl SigningRoute {
    pub const fn for_tag(tag: u64, multisig_payload: bool) -> Option<Self> {
        let Some(index) = variants::tag_to_index(tag) else {
            return None;
        };
        if user::is_user_signed(index) {
            return Some(Self::User);
        }
        Some(match (index, multisig_payload) {
            (52, false) => Self::SendMultiSig,
            (81, false) => Self::AgentSendAsset,
            _ => Self::Agent,
        })
    }
}
