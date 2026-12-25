//! User-signed actions. The MessagePack body and the typed-data message
//! share an ordered payload, but use different selectors and optional fields.
//! See RE-005-node115-action-signing and RE-015-signed-action-rmp-encoders-115.

use crate::eip712::{
    self, AbstractionKind, ChainSelector, Eip712FieldValue as Word, ProposalCategory,
    UserSignedSchema, VoteChoice,
};
use crate::variants::{ActionVariantInfo, ACTION_VARIANTS};
use crate::{error_display, recover, ActionContext, Address};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressEncoding {
    Hex,
    Base58,
}

impl AddressEncoding {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Base58 => "base58",
        }
    }
}

/// The data field of tag 0x8e. The bytes are opaque to the signing codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmRawTx<'a> {
    pub data: &'a [u8],
}

/// Only the payload wrappers insert these addresses, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultiSigPayload {
    pub payload_multi_sig_user: Address,
    pub outer_signer: Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserSignedAction<'a> {
    /// Native little-endian U256, as in the MessagePack action serializers.
    pub signature_chain_id_le: [u8; 32],
    pub chain: ChainSelector,
    pub action: UserAction<'a>,
}

// An absent name stays nil on the wire, but 0x4527580 signs an empty string.
// 0x24596c0 emits one letter for abstraction, unlike the digest wrappers.
#[derive(Clone, Copy)]
enum Field<'a> {
    Text(&'a str),
    AgentName(Option<&'a str>),
    Address(Address),
    Id([u8; 32]),
    Uint32(u32),
    Uint64(u64),
    Bool(bool),
    Bytes(&'a [u8]),
    Abstraction(AbstractionKind),
    Vote(VoteChoice),
    Category(ProposalCategory),
    Encoding(AddressEncoding),
}

impl<'a> Field<'a> {
    fn signed(self) -> Word<'a> {
        match self {
            Self::Text(s) => Word::String(s),
            Self::AgentName(s) => Word::String(s.unwrap_or_default()),
            Self::Address(a) => Word::Address(a),
            Self::Id(id) => Word::Bytes32(id),
            Self::Uint32(n) => Word::Uint32(n),
            Self::Uint64(n) => Word::Uint64(n),
            Self::Bool(b) => Word::Bool(b),
            Self::Bytes(b) => Word::Bytes(b),
            Self::Abstraction(a) => Word::String(a.label()),
            Self::Vote(v) => Word::String(v.label()),
            Self::Category(c) => Word::String(c.label()),
            Self::Encoding(e) => Word::String(e.label()),
        }
    }
}

// The indices are the 20 call arms in the 0x79b120 table. Keep the field
// order in one place for both encoders. Variant names here are EIP-712 names.
macro_rules! user_actions {
    ($($action:ident ($index:literal) { $($field:ident : $ty:ty => $kind:ident($key:literal)),+ $(,)? })+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum UserAction<'a> {
            $($action { $($field: $ty),+ }),+
        }

        pub(crate) const fn is_user_signed(index: usize) -> bool {
            matches!(index, $($index)|+)
        }

        impl<'a> UserAction<'a> {
            fn decode_fields(index:usize, reader:&mut named::Reader<'a>) -> Option<Self> {
                match index {
                    $($index => Some(Self::$action { $($field:reader.field($key)?),+ })),+,
                    _ => None,
                }
            }

            pub const fn variant(&self) -> &'static ActionVariantInfo {
                match self {
                    $(Self::$action { .. } => &ACTION_VARIANTS[$index]),+
                }
            }

            pub fn schema(&self, multisig: bool) -> &'static UserSignedSchema {
                let name = match self {
                    $(Self::$action { .. } => stringify!($action)),+
                };
                eip712::find_user_signed_schema(name, multisig).expect("paired #115 schema")
            }

            fn fields(self) -> Vec<(&'static str, Field<'a>)> {
                match self {
                    $(Self::$action { $($field),+ } => vec![$(($key, Field::$kind($field))),+]),+
                }
            }
        }
    }
}

user_actions! {
    ApproveAgent(1) {
        agent_address: Address => Address("agentAddress"),
        agent_name: Option<&'a str> => AgentName("agentName"),
        nonce: u64 => Uint64("nonce"),
    }
    LinkStakingUser(11) {
        user: Address => Address("user"),
        is_finalize: bool => Bool("isFinalize"),
        nonce: u64 => Uint64("nonce"),
    }
    SpotSend(29) {
        destination: &'a str => Text("destination"),
        token: &'a str => Text("token"),
        amount: &'a str => Text("amount"),
        time: u64 => Uint64("time"),
    }
    TokenDelegate(34) {
        validator: Address => Address("validator"),
        wei: u64 => Uint64("wei"),
        is_undelegate: bool => Bool("isUndelegate"),
        nonce: u64 => Uint64("nonce"),
    }
    UsdSend(40) {
        destination: &'a str => Text("destination"),
        amount: &'a str => Text("amount"),
        time: u64 => Uint64("time"),
    }
    Withdraw(48) {
        destination: &'a str => Text("destination"),
        amount: &'a str => Text("amount"),
        time: u64 => Uint64("time"),
    }
    GovPropose(49) {
        title: &'a str => Text("title"),
        description: &'a str => Text("description"),
        category: ProposalCategory => Category("category"),
        nonce: u64 => Uint64("nonce"),
    }
    GovVote(50) {
        id: [u8; 32] => Id("id"),
        choice: VoteChoice => Vote("choice"),
        nonce: u64 => Uint64("nonce"),
    }
    UsdClassTransfer(51) {
        amount: &'a str => Text("amount"),
        to_perp: bool => Bool("toPerp"),
        nonce: u64 => Uint64("nonce"),
    }
    ConvertToMultiSigUser(53) {
        signers: &'a str => Text("signers"),
        nonce: u64 => Uint64("nonce"),
    }
    ApproveBuilderFee(54) {
        max_fee_rate: &'a str => Text("maxFeeRate"),
        builder: Address => Address("builder"),
        nonce: u64 => Uint64("nonce"),
    }
    CWithdraw(61) { wei: u64 => Uint64("wei"), nonce: u64 => Uint64("nonce") }
    CDeposit(62) { wei: u64 => Uint64("wei"), nonce: u64 => Uint64("nonce") }
    CUserModify(63) {
        extend_long_term_staking: bool => Bool("extendLongTermStaking"),
        nonce: u64 => Uint64("nonce"),
    }
    SendAsset(69) {
        destination: &'a str => Text("destination"),
        source_dex: &'a str => Text("sourceDex"),
        destination_dex: &'a str => Text("destinationDex"),
        token: &'a str => Text("token"),
        amount: &'a str => Text("amount"),
        from_sub_account: &'a str => Text("fromSubAccount"),
        nonce: u64 => Uint64("nonce"),
    }
    UserDexAbstraction(73) {
        user: Address => Address("user"),
        enabled: bool => Bool("enabled"),
        nonce: u64 => Uint64("nonce"),
    }
    SendToEvmWithData(75) {
        token: &'a str => Text("token"),
        amount: &'a str => Text("amount"),
        source_dex: &'a str => Text("sourceDex"),
        destination_recipient: &'a str => Text("destinationRecipient"),
        address_encoding: AddressEncoding => Encoding("addressEncoding"),
        destination_chain_id: u32 => Uint32("destinationChainId"),
        gas_limit: u64 => Uint64("gasLimit"),
        data: &'a [u8] => Bytes("data"),
        nonce: u64 => Uint64("nonce"),
    }
    UserPortfolioMargin(76) {
        user: Address => Address("user"),
        enabled: bool => Bool("enabled"),
        nonce: u64 => Uint64("nonce"),
    }
    UserSetAbstraction(77) {
        user: Address => Address("user"),
        abstraction: AbstractionKind => Abstraction("abstraction"),
        nonce: u64 => Uint64("nonce"),
    }
    StakingLinkDisableTradingUser(85) {
        trading_user: Address => Address("tradingUser"),
        nonce: u64 => Uint64("nonce"),
    }
}

impl UserSignedAction<'_> {
    /// Compute the standalone or inner multisig digest. The signing chain ID
    /// is independent of the one-byte hyperliquidChain label.
    pub fn signing_digest(&self, payload: Option<MultiSigPayload>) -> [u8; 32] {
        let schema = self.action.schema(payload.is_some());
        let mut id = self.signature_chain_id_le;
        id.reverse();
        let mut words = vec![Word::String(self.chain.label())];
        if let Some(p) = payload {
            words.push(Word::Address(p.payload_multi_sig_user));
            words.push(Word::Address(p.outer_signer));
        }
        words.extend(
            self.action
                .fields()
                .into_iter()
                .map(|(_, value)| value.signed()),
        );
        eip712::signing_digest(id, schema.encode_type, &words)
    }

    /// Input layout at 0x1536a90 is two little-endian scalars followed by v.
    /// The curve can be shared with consensus verification.
    pub fn recover_signer<C: recover::Secp256k1>(
        &self,
        context: &ActionContext,
        curve: &C,
        signature: &[u8; 65],
        payload: Option<MultiSigPayload>,
    ) -> Result<Address, UserSigningError> {
        self.check_context(context)?;
        recover::recover_address(curve, signature, &self.signing_digest(payload))
            .map_err(UserSigningError::Recovery)
    }

    fn check_context(&self, context: &ActionContext) -> Result<(), UserSigningError> {
        // The same four checks precede recovery in both dispatchers, even
        // when the wire field is called time and when the vault is all zero.
        if self.chain != context.chain {
            return Err(UserSigningError::ChainMismatch);
        }
        if context.vault_address.is_some() {
            return Err(UserSigningError::Vault);
        }
        if self.action.nonce() != context.nonce {
            return Err(UserSigningError::NonceMismatch);
        }
        if context.expires_after.is_some() {
            return Err(UserSigningError::Expiry);
        }
        Ok(())
    }
}

impl UserAction<'_> {
    pub const fn nonce(&self) -> u64 {
        use UserAction::*;
        match *self {
            UsdSend { time, .. } | SpotSend { time, .. } | Withdraw { time, .. } => time,
            ApproveAgent { nonce, .. }
            | LinkStakingUser { nonce, .. }
            | TokenDelegate { nonce, .. }
            | GovPropose { nonce, .. }
            | GovVote { nonce, .. }
            | UsdClassTransfer { nonce, .. }
            | ConvertToMultiSigUser { nonce, .. }
            | ApproveBuilderFee { nonce, .. }
            | CWithdraw { nonce, .. }
            | CDeposit { nonce, .. }
            | CUserModify { nonce, .. }
            | SendAsset { nonce, .. }
            | UserDexAbstraction { nonce, .. }
            | SendToEvmWithData { nonce, .. }
            | UserPortfolioMargin { nonce, .. }
            | UserSetAbstraction { nonce, .. }
            | StakingLinkDisableTradingUser { nonce, .. } => nonce,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserSigningError {
    ChainMismatch,
    Vault,
    NonceMismatch,
    Expiry,
    Recovery(recover::RecoverError),
}

impl UserSigningError {
    pub const fn tag(self) -> u16 {
        match self {
            Self::ChainMismatch => error_display::TAG_MAINNET_TESTNET_SIGNATURE,
            Self::Vault => error_display::TAG_VAULT_FORBIDDEN,
            Self::NonceMismatch => error_display::TAG_NONCE_MISMATCH,
            Self::Expiry => error_display::TAG_EXPIRY_UNSUPPORTED,
            Self::Recovery(_) => error_display::TAG_RECOVERY_FAILED,
        }
    }
}

mod body;
pub use body::{encode_order, BodyError, MultiSigRecord, OrderBodyError, SignedBody};

mod gov_vote;
pub use gov_vote::GovVoteProjection;

mod l1;
pub use l1::{Aqav2Role, BorrowLendOperation, L1Action};

pub mod nested;
pub mod orders;
pub mod outcome;

mod signed;
pub use signed::{SignedAction, SignedActionError};

mod msgpack;
pub use msgpack::{
    AgentSendAsset, BorrowedWrite, BroadcasterWrite, ContainerMode, DataMode, DelayedWrite,
    EnvelopeError, GovernanceBody, GovernanceValue, LengthOverflow, MultiSigEnvelope, WriteFailure,
};

mod named;
pub use named::{
    DecodedMultiSig, MultiSigAccount, MultiSigError, MultiSigState, NamedAction, VoteGlobalSelector,
};
