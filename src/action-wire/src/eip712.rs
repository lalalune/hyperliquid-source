//! EIP-712 user-signed action signing domain, selector tables, 40 payload schemas, and digest computation.
//!
//! Anchored to `research/work-items/action-wire-signing-digest-115`
//! (38 resolved user-signed actions, 2,673 cases, 0 mismatches).

use crate::{keccak256, Address};

/// Exact EIP-712 domain type string observed in `0x169e950`.
pub const EIP712_DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// Exact EIP-712 domain name (`26` bytes).
pub const DOMAIN_NAME: &str = "HyperliquidSignTransaction";

/// Exact EIP-712 domain version (`1` byte).
pub const DOMAIN_VERSION: &str = "1";

/// Exact EIP-712 verifyingContract (always zero address across the user wrappers).
pub const VERIFYING_CONTRACT: Address = [0u8; 20];

/// Chain selector byte table (`0x648e198` / `0x458700`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChainSelector {
    Local = 0,
    Sandbox = 1,
    Testnet = 2,
    Mainnet = 3,
}

impl ChainSelector {
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Local),
            1 => Some(Self::Sandbox),
            2 => Some(Self::Testnet),
            3 => Some(Self::Mainnet),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Sandbox => "Sandbox",
            Self::Testnet => "Testnet",
            Self::Mainnet => "Mainnet",
        }
    }
}

/// Governance vote choice selector table (`selectors.tsv`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VoteChoice {
    Yes = 0,
    No = 1,
    Abstain = 2,
}

impl VoteChoice {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Abstain => "abstain",
        }
    }
}

/// Governance proposal category selector table (`selectors.tsv`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProposalCategory {
    Accelerated = 0,
    Constitutional = 1,
    Ecosystem = 2,
    Electoral = 3,
}

impl ProposalCategory {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Accelerated => "accelerated",
            Self::Constitutional => "constitutional",
            Self::Ecosystem => "ecosystem",
            Self::Electoral => "electoral",
        }
    }
}

/// User abstraction selector table (`selectors.tsv`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AbstractionKind {
    Default = 0,
    Disabled = 1,
    DexAbstraction = 2,
    UnifiedAccount = 3,
    PortfolioMargin = 4,
}

impl AbstractionKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Disabled => "disabled",
            Self::DexAbstraction => "dexAbstraction",
            Self::UnifiedAccount => "unifiedAccount",
            Self::PortfolioMargin => "portfolioMargin",
        }
    }
}

/// Typed field value encoded into a 32-byte EIP-712 ABI word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eip712FieldValue<'a> {
    String(&'a str),
    Address(Address),
    Uint32(u32),
    Uint64(u64),
    Bytes(&'a [u8]),
    Bool(bool),
    Bytes32([u8; 32]),
}

/// Encodes one EIP-712 field value into its 32-byte word.
pub fn encode_field_word(value: Eip712FieldValue<'_>) -> [u8; 32] {
    match value {
        Eip712FieldValue::String(s) => keccak256(s.as_bytes()),
        Eip712FieldValue::Address(addr) => {
            let mut word = [0u8; 32];
            word[12..32].copy_from_slice(&addr);
            word
        }
        Eip712FieldValue::Bytes(bytes) => keccak256(bytes),
        Eip712FieldValue::Uint32(v) => encode_field_word(Eip712FieldValue::Uint64(v.into())),
        Eip712FieldValue::Uint64(v) => {
            let mut word = [0u8; 32];
            word[24..32].copy_from_slice(&v.to_be_bytes());
            word
        }
        Eip712FieldValue::Bool(b) => {
            let mut word = [0u8; 32];
            word[31] = u8::from(b);
            word
        }
        Eip712FieldValue::Bytes32(b) => b,
    }
}

/// Optional domain fields read by 0x169e950, in EIP-712 order.
/// A present zero word or empty string contributes to both the type and the hash.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Eip712Domain<'a> {
    pub name: Option<&'a str>,
    pub version: Option<&'a str>,
    pub chain_id_be: Option<[u8; 32]>,
    pub verifying_contract: Option<Address>,
    pub salt: Option<[u8; 32]>,
}

impl<'a> Eip712Domain<'a> {
    fn fields(&self) -> [(&'static str, Option<Eip712FieldValue<'a>>); 5] {
        use Eip712FieldValue as Field;
        [
            ("string name", self.name.map(Field::String)),
            ("string version", self.version.map(Field::String)),
            ("uint256 chainId", self.chain_id_be.map(Field::Bytes32)),
            (
                "address verifyingContract",
                self.verifying_contract.map(Field::Address),
            ),
            ("bytes32 salt", self.salt.map(Field::Bytes32)),
        ]
    }

    pub fn encode_type(&self) -> std::borrow::Cow<'static, str> {
        if self.name.is_some()
            && self.version.is_some()
            && self.chain_id_be.is_some()
            && self.verifying_contract.is_some()
            && self.salt.is_none()
        {
            return EIP712_DOMAIN_TYPE.into();
        }
        let mut ty = String::from("EIP712Domain(");
        for (label, value) in self.fields() {
            if value.is_some() {
                if !ty.ends_with('(') {
                    ty.push(',');
                }
                ty.push_str(label);
            }
        }
        ty.push(')');
        ty.into()
    }

    pub fn separator(&self) -> [u8; 32] {
        let mut buf = [0u8; 6 * 32];
        buf[..32].copy_from_slice(&keccak256(self.encode_type().as_bytes()));
        let mut used = 32;
        for (_, value) in self.fields() {
            if let Some(field) = value {
                buf[used..used + 32].copy_from_slice(&encode_field_word(field));
                used += 32;
            }
        }
        keccak256(&buf[..used])
    }
}

/// Computes `domainSeparator` for the fixed Hyperliquid EIP-712 domain (`0x169e950`).
///
/// `chain_id_be` is the big-endian 256-bit `uint256 chainId` word.
pub fn domain_separator(chain_id_be: [u8; 32]) -> [u8; 32] {
    domain_with_name(DOMAIN_NAME, chain_id_be)
}

pub(crate) fn domain_with_name(name: &str, chain_id_be: [u8; 32]) -> [u8; 32] {
    Eip712Domain {
        name: Some(name),
        version: Some(DOMAIN_VERSION),
        chain_id_be: Some(chain_id_be),
        verifying_contract: Some(VERIFYING_CONTRACT),
        salt: None,
    }
    .separator()
}

/// Convenience helper computing [`domain_separator`] from a `u64` chain ID.
pub fn domain_separator_u64(chain_id: u64) -> [u8; 32] {
    let mut be = [0u8; 32];
    be[24..32].copy_from_slice(&chain_id.to_be_bytes());
    domain_separator(be)
}

/// Computes `structHash = keccak256(keccak256(encode_type) || word_1 || ... || word_n)`.
pub fn struct_hash(encode_type: &str, fields: &[Eip712FieldValue<'_>]) -> [u8; 32] {
    let type_hash = keccak256(encode_type.as_bytes());
    let mut preimage = Vec::with_capacity(32 * (1 + fields.len()));
    preimage.extend_from_slice(&type_hash);
    for &field in fields {
        preimage.extend_from_slice(&encode_field_word(field));
    }
    keccak256(&preimage)
}

/// Computes `keccak256(0x19 || 0x01 || domain_separator || struct_hash)`.
/// In the SendMultiSig wrapper (`0x3bcae80`), `0x44e5db0` concatenates
/// the three slices. The wrapper then hashes the resulting 66 bytes.
pub fn signing_digest(
    chain_id_be: [u8; 32],
    encode_type: &str,
    fields: &[Eip712FieldValue<'_>],
) -> [u8; 32] {
    digest(
        domain_separator(chain_id_be),
        struct_hash(encode_type, fields),
    )
}

pub(crate) fn digest(domain: [u8; 32], st: [u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 66];
    preimage[0] = 0x19;
    preimage[1] = 0x01;
    preimage[2..34].copy_from_slice(&domain);
    preimage[34..66].copy_from_slice(&st);
    keccak256(&preimage)
}

/// One user-signed EIP-712 schema, with the address of its #115 digest wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserSignedSchema {
    pub action: &'static str,
    pub is_multisig_payload: bool,
    pub wrapper_va: u64,
    pub encode_type: &'static str,
}

/// All 20 actions with both standalone and multisig payload wrappers.
pub const USER_SIGNED_SCHEMAS: [UserSignedSchema; 40] = [
    UserSignedSchema { action: "CWithdraw", is_multisig_payload: true, wrapper_va: 0x442f740, encode_type: "HyperliquidTransaction:CWithdraw(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,uint64 wei,uint64 nonce)" },
    UserSignedSchema { action: "SendAsset", is_multisig_payload: true, wrapper_va: 0x4430f50, encode_type: "HyperliquidTransaction:SendAsset(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string destination,string sourceDex,string destinationDex,string token,string amount,string fromSubAccount,uint64 nonce)" },
    UserSignedSchema { action: "GovPropose", is_multisig_payload: true, wrapper_va: 0x442f3d0, encode_type: "HyperliquidTransaction:GovPropose(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string title,string description,string category,uint64 nonce)" },
    UserSignedSchema { action: "CUserModify", is_multisig_payload: true, wrapper_va: 0x4430500, encode_type: "HyperliquidTransaction:CUserModify(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,bool extendLongTermStaking,uint64 nonce)" },
    UserSignedSchema { action: "GovVote", is_multisig_payload: false, wrapper_va: 0x4431640, encode_type: "HyperliquidTransaction:GovVote(string hyperliquidChain,bytes32 id,string choice,uint64 nonce)" },
    UserSignedSchema { action: "UsdSend", is_multisig_payload: false, wrapper_va: 0x44338b0, encode_type: "HyperliquidTransaction:UsdSend(string hyperliquidChain,string destination,string amount,uint64 time)" },
    UserSignedSchema { action: "ApproveAgent", is_multisig_payload: true, wrapper_va: 0x442f060, encode_type: "HyperliquidTransaction:ApproveAgent(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,address agentAddress,string agentName,uint64 nonce)" },
    UserSignedSchema { action: "TokenDelegate", is_multisig_payload: true, wrapper_va: 0x44312d0, encode_type: "HyperliquidTransaction:TokenDelegate(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,address validator,uint64 wei,bool isUndelegate,uint64 nonce)" },
    UserSignedSchema { action: "CDeposit", is_multisig_payload: false, wrapper_va: 0x442e980, encode_type: "HyperliquidTransaction:CDeposit(string hyperliquidChain,uint64 wei,uint64 nonce)" },
    UserSignedSchema { action: "SpotSend", is_multisig_payload: false, wrapper_va: 0x4432400, encode_type: "HyperliquidTransaction:SpotSend(string hyperliquidChain,string destination,string token,string amount,uint64 time)" },
    UserSignedSchema { action: "Withdraw", is_multisig_payload: false, wrapper_va: 0x4430870, encode_type: "HyperliquidTransaction:Withdraw(string hyperliquidChain,string destination,string amount,uint64 time)" },
    UserSignedSchema { action: "CWithdraw", is_multisig_payload: false, wrapper_va: 0x4435b50, encode_type: "HyperliquidTransaction:CWithdraw(string hyperliquidChain,uint64 wei,uint64 nonce)" },
    UserSignedSchema { action: "LinkStakingUser", is_multisig_payload: true, wrapper_va: 0x4435ec0, encode_type: "HyperliquidTransaction:LinkStakingUser(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,address user,bool isFinalize,uint64 nonce)" },
    UserSignedSchema { action: "SendAsset", is_multisig_payload: false, wrapper_va: 0x44331c0, encode_type: "HyperliquidTransaction:SendAsset(string hyperliquidChain,string destination,string sourceDex,string destinationDex,string token,string amount,string fromSubAccount,uint64 nonce)" },
    UserSignedSchema { action: "UsdClassTransfer", is_multisig_payload: true, wrapper_va: 0x4436230, encode_type: "HyperliquidTransaction:UsdClassTransfer(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string amount,bool toPerp,uint64 nonce)" },
    UserSignedSchema { action: "ApproveBuilderFee", is_multisig_payload: true, wrapper_va: 0x44319b0, encode_type: "HyperliquidTransaction:ApproveBuilderFee(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string maxFeeRate,address builder,uint64 nonce)" },
    UserSignedSchema { action: "GovPropose", is_multisig_payload: false, wrapper_va: 0x44357e0, encode_type: "HyperliquidTransaction:GovPropose(string hyperliquidChain,string title,string description,string category,uint64 nonce)" },
    UserSignedSchema { action: "UserDexAbstraction", is_multisig_payload: true, wrapper_va: 0x4435470, encode_type: "HyperliquidTransaction:UserDexAbstraction(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,address user,bool enabled,uint64 nonce)" },
    UserSignedSchema { action: "UserSetAbstraction", is_multisig_payload: true, wrapper_va: 0x4432770, encode_type: "HyperliquidTransaction:UserSetAbstraction(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,address user,string abstraction,uint64 nonce)" },
    UserSignedSchema { action: "UserPortfolioMargin", is_multisig_payload: true, wrapper_va: 0x4433540, encode_type: "HyperliquidTransaction:UserPortfolioMargin(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,address user,bool enabled,uint64 nonce)" },
    UserSignedSchema { action: "CUserModify", is_multisig_payload: false, wrapper_va: 0x4436910, encode_type: "HyperliquidTransaction:CUserModify(string hyperliquidChain,bool extendLongTermStaking,uint64 nonce)" },
    UserSignedSchema { action: "ApproveAgent", is_multisig_payload: false, wrapper_va: 0x442e610, encode_type: "HyperliquidTransaction:ApproveAgent(string hyperliquidChain,address agentAddress,string agentName,uint64 nonce)" },
    UserSignedSchema { action: "ConvertToMultiSigUser", is_multisig_payload: true, wrapper_va: 0x4431d20, encode_type: "HyperliquidTransaction:ConvertToMultiSigUser(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string signers,uint64 nonce)" },
    UserSignedSchema { action: "TokenDelegate", is_multisig_payload: false, wrapper_va: 0x4434a00, encode_type: "HyperliquidTransaction:TokenDelegate(string hyperliquidChain,address validator,uint64 wei,bool isUndelegate,uint64 nonce)" },
    UserSignedSchema { action: "ConvertToMultiSigUser", is_multisig_payload: false, wrapper_va: 0x442e2a0, encode_type: "HyperliquidTransaction:ConvertToMultiSigUser(string hyperliquidChain,string signers,uint64 nonce)" },
    UserSignedSchema { action: "Withdraw", is_multisig_payload: true, wrapper_va: 0x442ecf0, encode_type: "HyperliquidTransaction:Withdraw(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string destination,string amount,uint64 time)" },
    UserSignedSchema { action: "StakingLinkDisableTradingUser", is_multisig_payload: false, wrapper_va: 0x442fab0, encode_type: "HyperliquidTransaction:StakingLinkDisableTradingUser(string hyperliquidChain,address tradingUser,uint64 nonce)" },
    UserSignedSchema { action: "GovVote", is_multisig_payload: true, wrapper_va: 0x442fe20, encode_type: "HyperliquidTransaction:GovVote(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,bytes32 id,string choice,uint64 nonce)" },
    UserSignedSchema { action: "UsdClassTransfer", is_multisig_payload: false, wrapper_va: 0x4430190, encode_type: "HyperliquidTransaction:UsdClassTransfer(string hyperliquidChain,string amount,bool toPerp,uint64 nonce)" },
    UserSignedSchema { action: "LinkStakingUser", is_multisig_payload: false, wrapper_va: 0x4430be0, encode_type: "HyperliquidTransaction:LinkStakingUser(string hyperliquidChain,address user,bool isFinalize,uint64 nonce)" },
    UserSignedSchema { action: "UserDexAbstraction", is_multisig_payload: false, wrapper_va: 0x4432090, encode_type: "HyperliquidTransaction:UserDexAbstraction(string hyperliquidChain,address user,bool enabled,uint64 nonce)" },
    UserSignedSchema { action: "UserPortfolioMargin", is_multisig_payload: false, wrapper_va: 0x4432ae0, encode_type: "HyperliquidTransaction:UserPortfolioMargin(string hyperliquidChain,address user,bool enabled,uint64 nonce)" },
    UserSignedSchema { action: "UsdSend", is_multisig_payload: true, wrapper_va: 0x4432e50, encode_type: "HyperliquidTransaction:UsdSend(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string destination,string amount,uint64 time)" },
    UserSignedSchema { action: "StakingLinkDisableTradingUser", is_multisig_payload: true, wrapper_va: 0x4433c20, encode_type: "HyperliquidTransaction:StakingLinkDisableTradingUser(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,address tradingUser,uint64 nonce)" },
    UserSignedSchema { action: "CDeposit", is_multisig_payload: true, wrapper_va: 0x4434320, encode_type: "HyperliquidTransaction:CDeposit(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,uint64 wei,uint64 nonce)" },
    UserSignedSchema { action: "UserSetAbstraction", is_multisig_payload: false, wrapper_va: 0x4434690, encode_type: "HyperliquidTransaction:UserSetAbstraction(string hyperliquidChain,address user,string abstraction,uint64 nonce)" },
    UserSignedSchema { action: "SpotSend", is_multisig_payload: true, wrapper_va: 0x4435100, encode_type: "HyperliquidTransaction:SpotSend(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string destination,string token,string amount,uint64 time)" },
    UserSignedSchema { action: "ApproveBuilderFee", is_multisig_payload: false, wrapper_va: 0x44365a0, encode_type: "HyperliquidTransaction:ApproveBuilderFee(string hyperliquidChain,string maxFeeRate,address builder,uint64 nonce)" },
    UserSignedSchema { action: "SendToEvmWithData", is_multisig_payload: false, wrapper_va: 0x4434d70, encode_type: "HyperliquidTransaction:SendToEvmWithData(string hyperliquidChain,string token,string amount,string sourceDex,string destinationRecipient,string addressEncoding,uint32 destinationChainId,uint64 gasLimit,bytes data,uint64 nonce)" },
    UserSignedSchema { action: "SendToEvmWithData", is_multisig_payload: true, wrapper_va: 0x4433f90, encode_type: "HyperliquidTransaction:SendToEvmWithData(string hyperliquidChain,address payloadMultiSigUser,address outerSigner,string token,string amount,string sourceDex,string destinationRecipient,string addressEncoding,uint32 destinationChainId,uint64 gasLimit,bytes data,uint64 nonce)" },
];

/// Separate outer envelope at 0x3bcae80. Its input is the already computed action hash.
pub const SEND_MULTI_SIG: UserSignedSchema = UserSignedSchema {
    action: "SendMultiSig",
    is_multisig_payload: false,
    wrapper_va: 0x3bcae80,
    encode_type: "HyperliquidTransaction:SendMultiSig(string hyperliquidChain,bytes32 multiSigActionHash,uint64 nonce)",
};

pub fn send_multi_sig_digest(
    chain_id_be: [u8; 32],
    chain: ChainSelector,
    action_hash: [u8; 32],
    nonce: u64,
) -> [u8; 32] {
    signing_digest(
        chain_id_be,
        SEND_MULTI_SIG.encode_type,
        &[
            Eip712FieldValue::String(chain.label()),
            Eip712FieldValue::Bytes32(action_hash),
            Eip712FieldValue::Uint64(nonce),
        ],
    )
}

/// Looks up a user-signed schema by action name and multisig payload mode.
pub fn find_user_signed_schema(
    action: &str,
    is_multisig_payload: bool,
) -> Option<&'static UserSignedSchema> {
    USER_SIGNED_SCHEMAS
        .iter()
        .chain(std::iter::once(&SEND_MULTI_SIG))
        .find(|s| s.action == action && s.is_multisig_payload == is_multisig_payload)
}
