// RE-005 / #3912: node #115 EIP-712 user-signed action structs with their non-String field types:
// agent names (Option<String> via fields::agent_name_token), abstraction (fields::abstraction_token),
// vote choice, proposal category and address encoding (enum Display inside this crate), data (bytes::Bytes).
// Chain comes from the network rlib (RE-010-node115-action-struct-hash/chain.rs). MIT licensed.
use ethers_core::{
    abi::{encode, ParamType, Token},
    types::{
        transaction::eip712::{encode_eip712_type as field, make_type_hash, EIP712Domain, Eip712, Eip712Error},
        H160, U256,
    },
    utils::keccak256,
};
#[global_allocator]
pub static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
const PREFIX: &str = "HyperliquidTransaction:";

pub use network::Chain;

#[repr(C, align(8))]
pub struct Word(pub [u8; 32]);

#[inline(never)]
fn key(raw: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for ch in raw.chars() {
        if ch == '_' {
            upper = true;
        } else if upper {
            out.push(ch.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn domain_of(chain_id: U256) -> Result<EIP712Domain, Eip712Error> {
    Ok(EIP712Domain {
        name: Some("HyperliquidSignTransaction".to_string()),
        version: Some("1".to_string()),
        chain_id: Some(chain_id),
        verifying_contract: Some(H160::zero()),
        salt: None,
    })
}

/// A43cea10: HyperliquidTransaction:CWithdraw, type builder 0x43cea10, struct hash at the caller.
pub struct A43cea10 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub wei: u64,
    pub nonce: u64,
}
impl Eip712 for A43cea10 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}CWithdraw", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("wei"), ParamType::Uint(64)),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Uint(self.wei.into())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43cf850: HyperliquidTransaction:SendAsset, type builder 0x43cf850, struct hash at the caller.
pub struct A43cf850 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub destination: String,
    pub source_dex: String,
    pub destination_dex: String,
    pub token: String,
    pub amount: String,
    pub from_sub_account: String,
    pub nonce: u64,
}
impl Eip712 for A43cf850 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}SendAsset", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("destination"), ParamType::String),
                (key("source_dex"), ParamType::String),
                (key("destination_dex"), ParamType::String),
                (key("token"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("from_sub_account"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.source_dex.clone())),
            field(Token::String(self.destination_dex.clone())),
            field(Token::String(self.token.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::String(self.from_sub_account.clone())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d0740: HyperliquidTransaction:GovPropose, type builder 0x43d0740, struct hash at the caller.
pub struct A43d0740 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub title: String,
    pub description: String,
    pub category: ProposalCategory,
    pub nonce: u64,
}
impl Eip712 for A43d0740 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}GovPropose", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("title"), ParamType::String),
                (key("description"), ParamType::String),
                (key("category"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.title.clone())),
            field(Token::String(self.description.clone())),
            field(Token::String(self.category.to_string())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d1c50: HyperliquidTransaction:CUserModify, type builder 0x43d1c50, struct hash at the caller.
pub struct A43d1c50 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub extend_long_term_staking: bool,
    pub nonce: u64,
}
impl Eip712 for A43d1c50 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}CUserModify", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("extend_long_term_staking"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Bool(self.extend_long_term_staking)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d2680: HyperliquidTransaction:GovVote, type builder 0x43d2680, struct hash at the caller.
pub struct A43d2680 {
    pub chain_id: U256,
    pub chain: Chain,
    pub id: Word,
    pub choice: VoteChoice,
    pub nonce: u64,
}
impl Eip712 for A43d2680 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}GovVote", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("id"), ParamType::FixedBytes(32)),
                (key("choice"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::FixedBytes(self.id.0.to_vec())),
            field(Token::String(self.choice.to_string())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d3130: HyperliquidTransaction:UsdSend, type builder 0x43d3130, struct hash at the caller.
pub struct A43d3130 {
    pub chain_id: U256,
    pub chain: Chain,
    pub destination: String,
    pub amount: String,
    pub time: u64,
}
impl Eip712 for A43d3130 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UsdSend", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("destination"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("time"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::Uint(self.time.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d3c70: HyperliquidTransaction:ApproveAgent, type builder 0x43d3c70, struct hash at the caller.
pub struct A43d3c70 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub agent_address: H160,
    pub agent_name: Option<String>,
    pub nonce: u64,
}
impl Eip712 for A43d3c70 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}ApproveAgent", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("agent_address"), ParamType::Address),
                (key("agent_name"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Address(self.agent_address)),
            field(fields::agent_name_token(&self.agent_name)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d4a40: HyperliquidTransaction:TokenDelegate, type builder 0x43d4a40, struct hash at the caller.
pub struct A43d4a40 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub validator: H160,
    pub wei: u64,
    pub is_undelegate: bool,
    pub nonce: u64,
}
impl Eip712 for A43d4a40 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}TokenDelegate", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("validator"), ParamType::Address),
                (key("wei"), ParamType::Uint(64)),
                (key("is_undelegate"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Address(self.validator)),
            field(Token::Uint(self.wei.into())),
            field(Token::Bool(self.is_undelegate)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d5840: HyperliquidTransaction:CDeposit, type builder 0x43d5840, struct hash at the caller.
pub struct A43d5840 {
    pub chain_id: U256,
    pub chain: Chain,
    pub wei: u64,
    pub nonce: u64,
}
impl Eip712 for A43d5840 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}CDeposit", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("wei"), ParamType::Uint(64)),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Uint(self.wei.into())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d6220: HyperliquidTransaction:SpotSend, type builder 0x43d6220, struct hash at the caller.
pub struct A43d6220 {
    pub chain_id: U256,
    pub chain: Chain,
    pub destination: String,
    pub token: String,
    pub amount: String,
    pub time: u64,
}
impl Eip712 for A43d6220 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}SpotSend", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("destination"), ParamType::String),
                (key("token"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("time"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.token.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::Uint(self.time.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d7170: HyperliquidTransaction:Withdraw, type builder 0x43d7170, struct hash at the caller.
pub struct A43d7170 {
    pub chain_id: U256,
    pub chain: Chain,
    pub destination: String,
    pub amount: String,
    pub time: u64,
}
impl Eip712 for A43d7170 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}Withdraw", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("destination"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("time"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::Uint(self.time.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d8140: HyperliquidTransaction:CWithdraw, type builder 0x43d8140, struct hash at the caller.
pub struct A43d8140 {
    pub chain_id: U256,
    pub chain: Chain,
    pub wei: u64,
    pub nonce: u64,
}
impl Eip712 for A43d8140 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}CWithdraw", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("wei"), ParamType::Uint(64)),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Uint(self.wei.into())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d8a10: HyperliquidTransaction:LinkStakingUser, type builder 0x43d8a10, struct hash at the caller.
pub struct A43d8a10 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub user: H160,
    pub is_finalize: bool,
    pub nonce: u64,
}
impl Eip712 for A43d8a10 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}LinkStakingUser", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("user"), ParamType::Address),
                (key("is_finalize"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Address(self.user)),
            field(Token::Bool(self.is_finalize)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43d98a0: HyperliquidTransaction:SendAsset, type builder 0x43d98a0, struct hash at the caller.
pub struct A43d98a0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub destination: String,
    pub source_dex: String,
    pub destination_dex: String,
    pub token: String,
    pub amount: String,
    pub from_sub_account: String,
    pub nonce: u64,
}
impl Eip712 for A43d98a0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}SendAsset", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("destination"), ParamType::String),
                (key("source_dex"), ParamType::String),
                (key("destination_dex"), ParamType::String),
                (key("token"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("from_sub_account"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.source_dex.clone())),
            field(Token::String(self.destination_dex.clone())),
            field(Token::String(self.token.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::String(self.from_sub_account.clone())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43da950: HyperliquidTransaction:UsdClassTransfer, type builder 0x43da950, struct hash at the caller.
pub struct A43da950 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub amount: String,
    pub to_perp: bool,
    pub nonce: u64,
}
impl Eip712 for A43da950 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UsdClassTransfer", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("amount"), ParamType::String),
                (key("to_perp"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.amount.clone())),
            field(Token::Bool(self.to_perp)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43db410: HyperliquidTransaction:ApproveBuilderFee, type builder 0x43db410, struct hash at the caller.
pub struct A43db410 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub max_fee_rate: String,
    pub builder: H160,
    pub nonce: u64,
}
impl Eip712 for A43db410 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}ApproveBuilderFee", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("max_fee_rate"), ParamType::String),
                (key("builder"), ParamType::Address),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.max_fee_rate.clone())),
            field(Token::Address(self.builder)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A43dbfa0: HyperliquidTransaction:GovPropose, type builder 0x43dbfa0, struct hash at the caller.
pub struct A43dbfa0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub title: String,
    pub description: String,
    pub category: ProposalCategory,
    pub nonce: u64,
}
impl Eip712 for A43dbfa0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}GovPropose", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("title"), ParamType::String),
                (key("description"), ParamType::String),
                (key("category"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.title.clone())),
            field(Token::String(self.description.clone())),
            field(Token::String(self.category.to_string())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A44274e0: HyperliquidTransaction:UserDexAbstraction, type builder 0x44274e0, struct hash at the caller.
pub struct A44274e0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub user: H160,
    pub enabled: bool,
    pub nonce: u64,
}
impl Eip712 for A44274e0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UserDexAbstraction", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("user"), ParamType::Address),
                (key("enabled"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Address(self.user)),
            field(Token::Bool(self.enabled)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4427f40: HyperliquidTransaction:UserSetAbstraction, type builder 0x4427f40, struct hash at the caller.
pub struct A4427f40 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub user: H160,
    pub abstraction: fields::Abstraction,
    pub nonce: u64,
}
impl Eip712 for A4427f40 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UserSetAbstraction", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("user"), ParamType::Address),
                (key("abstraction"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Address(self.user)),
            field(fields::abstraction_token(&self.abstraction)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A44290c0: HyperliquidTransaction:SendToEvmWithData, type builder 0x44290c0, struct hash at the caller.
pub struct A44290c0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub token: String,
    pub amount: String,
    pub source_dex: String,
    pub destination_recipient: String,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: u32,
    pub gas_limit: u64,
    pub data: bytes::Bytes,
    pub nonce: u64,
}
impl Eip712 for A44290c0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}SendToEvmWithData", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("token"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("source_dex"), ParamType::String),
                (key("destination_recipient"), ParamType::String),
                (key("address_encoding"), ParamType::String),
                (key("destination_chain_id"), ParamType::Uint(32)),
                (key("gas_limit"), ParamType::Uint(64)),
                (key("data"), ParamType::Bytes),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.token.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::String(self.source_dex.clone())),
            field(Token::String(self.destination_recipient.clone())),
            field(Token::String(self.address_encoding.to_string())),
            field(Token::Uint(self.destination_chain_id.into())),
            field(Token::Uint(self.gas_limit.into())),
            field(bytes_token(self.data.clone())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4429e40: HyperliquidTransaction:UserPortfolioMargin, type builder 0x4429e40, struct hash at the caller.
pub struct A4429e40 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub user: H160,
    pub enabled: bool,
    pub nonce: u64,
}
impl Eip712 for A4429e40 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UserPortfolioMargin", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("user"), ParamType::Address),
                (key("enabled"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Address(self.user)),
            field(Token::Bool(self.enabled)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A442a730: HyperliquidTransaction:CUserModify, type builder 0x442a730, struct hash at the caller.
pub struct A442a730 {
    pub chain_id: U256,
    pub chain: Chain,
    pub extend_long_term_staking: bool,
    pub nonce: u64,
}
impl Eip712 for A442a730 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}CUserModify", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("extend_long_term_staking"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Bool(self.extend_long_term_staking)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A442b7a0: HyperliquidTransaction:ApproveAgent, type builder 0x442b7a0, struct hash at the caller.
pub struct A442b7a0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub agent_address: H160,
    pub agent_name: Option<String>,
    pub nonce: u64,
}
impl Eip712 for A442b7a0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}ApproveAgent", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("agent_address"), ParamType::Address),
                (key("agent_name"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.agent_address)),
            field(fields::agent_name_token(&self.agent_name)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A442c0d0: HyperliquidTransaction:ConvertToMultiSigUser, type builder 0x442c0d0, struct hash at the caller.
pub struct A442c0d0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub signers: String,
    pub nonce: u64,
}
impl Eip712 for A442c0d0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}ConvertToMultiSigUser", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("signers"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.signers.clone())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A442ca30: HyperliquidTransaction:TokenDelegate, type builder 0x442ca30, struct hash at the caller.
pub struct A442ca30 {
    pub chain_id: U256,
    pub chain: Chain,
    pub validator: H160,
    pub wei: u64,
    pub is_undelegate: bool,
    pub nonce: u64,
}
impl Eip712 for A442ca30 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}TokenDelegate", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("validator"), ParamType::Address),
                (key("wei"), ParamType::Uint(64)),
                (key("is_undelegate"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.validator)),
            field(Token::Uint(self.wei.into())),
            field(Token::Bool(self.is_undelegate)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A44372e0: HyperliquidTransaction:LinkStakingUser, type builder 0x44372e0, struct hash at the caller.
pub struct A44372e0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub user: H160,
    pub is_finalize: bool,
    pub nonce: u64,
}
impl Eip712 for A44372e0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}LinkStakingUser", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("user"), ParamType::Address),
                (key("is_finalize"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.user)),
            field(Token::Bool(self.is_finalize)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4437d50: HyperliquidTransaction:UsdClassTransfer, type builder 0x4437d50, struct hash at the caller.
pub struct A4437d50 {
    pub chain_id: U256,
    pub chain: Chain,
    pub amount: String,
    pub to_perp: bool,
    pub nonce: u64,
}
impl Eip712 for A4437d50 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UsdClassTransfer", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("amount"), ParamType::String),
                (key("to_perp"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.amount.clone())),
            field(Token::Bool(self.to_perp)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4438640: HyperliquidTransaction:StakingLinkDisableTradingUser, type builder 0x4438640, struct hash at the caller.
pub struct A4438640 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub trading_user: H160,
    pub nonce: u64,
}
impl Eip712 for A4438640 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}StakingLinkDisableTradingUser", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("trading_user"), ParamType::Address),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Address(self.trading_user)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4438f80: HyperliquidTransaction:ApproveBuilderFee, type builder 0x4438f80, struct hash at the caller.
pub struct A4438f80 {
    pub chain_id: U256,
    pub chain: Chain,
    pub max_fee_rate: String,
    pub builder: H160,
    pub nonce: u64,
}
impl Eip712 for A4438f80 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}ApproveBuilderFee", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("max_fee_rate"), ParamType::String),
                (key("builder"), ParamType::Address),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.max_fee_rate.clone())),
            field(Token::Address(self.builder)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A443a170: HyperliquidTransaction:SendToEvmWithData, type builder 0x443a170, struct hash at the caller.
pub struct A443a170 {
    pub chain_id: U256,
    pub chain: Chain,
    pub token: String,
    pub amount: String,
    pub source_dex: String,
    pub destination_recipient: String,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: u32,
    pub gas_limit: u64,
    pub data: bytes::Bytes,
    pub nonce: u64,
}
impl Eip712 for A443a170 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}SendToEvmWithData", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("token"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("source_dex"), ParamType::String),
                (key("destination_recipient"), ParamType::String),
                (key("address_encoding"), ParamType::String),
                (key("destination_chain_id"), ParamType::Uint(32)),
                (key("gas_limit"), ParamType::Uint(64)),
                (key("data"), ParamType::Bytes),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.token.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::String(self.source_dex.clone())),
            field(Token::String(self.destination_recipient.clone())),
            field(Token::String(self.address_encoding.to_string())),
            field(Token::Uint(self.destination_chain_id.into())),
            field(Token::Uint(self.gas_limit.into())),
            field(bytes_token(self.data.clone())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A443ad00: HyperliquidTransaction:UserDexAbstraction, type builder 0x443ad00, struct hash at the caller.
pub struct A443ad00 {
    pub chain_id: U256,
    pub chain: Chain,
    pub user: H160,
    pub enabled: bool,
    pub nonce: u64,
}
impl Eip712 for A443ad00 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UserDexAbstraction", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("user"), ParamType::Address),
                (key("enabled"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.user)),
            field(Token::Bool(self.enabled)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A443b560: HyperliquidTransaction:UserSetAbstraction, type builder 0x443b560, struct hash at the caller.
pub struct A443b560 {
    pub chain_id: U256,
    pub chain: Chain,
    pub user: H160,
    pub abstraction: fields::Abstraction,
    pub nonce: u64,
}
impl Eip712 for A443b560 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UserSetAbstraction", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("user"), ParamType::Address),
                (key("abstraction"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.user)),
            field(fields::abstraction_token(&self.abstraction)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A443bec0: HyperliquidTransaction:UserPortfolioMargin, type builder 0x443bec0, struct hash at the caller.
pub struct A443bec0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub user: H160,
    pub enabled: bool,
    pub nonce: u64,
}
impl Eip712 for A443bec0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UserPortfolioMargin", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("user"), ParamType::Address),
                (key("enabled"), ParamType::Bool),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.user)),
            field(Token::Bool(self.enabled)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A443ccc0: HyperliquidTransaction:ConvertToMultiSigUser, type builder 0x443ccc0, struct hash at the caller.
pub struct A443ccc0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub signers: String,
    pub nonce: u64,
}
impl Eip712 for A443ccc0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}ConvertToMultiSigUser", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("signers"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::String(self.signers.clone())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A443db40: HyperliquidTransaction:StakingLinkDisableTradingUser, type builder 0x443db40, struct hash at the caller.
pub struct A443db40 {
    pub chain_id: U256,
    pub chain: Chain,
    pub trading_user: H160,
    pub nonce: u64,
}
impl Eip712 for A443db40 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}StakingLinkDisableTradingUser", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("trading_user"), ParamType::Address),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.trading_user)),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A45001d0: HyperliquidTransaction:GovVote, type builder 0x45001d0, struct hash at the caller.
pub struct A45001d0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub id: Word,
    pub choice: VoteChoice,
    pub nonce: u64,
}
impl Eip712 for A45001d0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}GovVote", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("id"), ParamType::FixedBytes(32)),
                (key("choice"), ParamType::String),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::FixedBytes(self.id.0.to_vec())),
            field(Token::String(self.choice.to_string())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4500d70: HyperliquidTransaction:UsdSend, type builder 0x4500d70, struct hash at the caller.
pub struct A4500d70 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub destination: String,
    pub amount: String,
    pub time: u64,
}
impl Eip712 for A4500d70 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}UsdSend", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("destination"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("time"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::Uint(self.time.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4502020: HyperliquidTransaction:CDeposit, type builder 0x4502020, struct hash at the caller.
pub struct A4502020 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub wei: u64,
    pub nonce: u64,
}
impl Eip712 for A4502020 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}CDeposit", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("wei"), ParamType::Uint(64)),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::Uint(self.wei.into())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A45030d0: HyperliquidTransaction:SpotSend, type builder 0x45030d0, struct hash at the caller.
pub struct A45030d0 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub destination: String,
    pub token: String,
    pub amount: String,
    pub time: u64,
}
impl Eip712 for A45030d0 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}SpotSend", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("destination"), ParamType::String),
                (key("token"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("time"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.token.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::Uint(self.time.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// A4503e70: HyperliquidTransaction:Withdraw, type builder 0x4503e70, struct hash at the caller.
pub struct A4503e70 {
    pub chain_id: U256,
    pub chain: Chain,
    pub payload_multi_sig_user: H160,
    pub outer_signer: H160,
    pub destination: String,
    pub amount: String,
    pub time: u64,
}
impl Eip712 for A4503e70 {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        domain_of(self.chain_id)
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}Withdraw", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("payload_multi_sig_user"), ParamType::Address),
                (key("outer_signer"), ParamType::Address),
                (key("destination"), ParamType::String),
                (key("amount"), ParamType::String),
                (key("time"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::Address(self.payload_multi_sig_user)),
            field(Token::Address(self.outer_signer)),
            field(Token::String(self.destination.clone())),
            field(Token::String(self.amount.clone())),
            field(Token::Uint(self.time.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

#[derive(Copy, Clone, PartialEq)]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}
impl std::fmt::Display for VoteChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let name = match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Abstain => "abstain",
        };
        write!(f, "{}", name)
    }
}

#[derive(Copy, Clone, PartialEq)]
pub enum ProposalCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}
impl std::fmt::Display for ProposalCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let name = match self {
            Self::Accelerated => "accelerated",
            Self::Constitutional => "constitutional",
            Self::Ecosystem => "ecosystem",
            Self::Electoral => "electoral",
        };
        write!(f, "{}", name)
    }
}

#[derive(Copy, Clone, PartialEq)]
pub enum AddressEncoding {
    Hex,
    Base58,
}
impl std::fmt::Display for AddressEncoding {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let name = match self {
            Self::Hex => "hex",
            Self::Base58 => "base58",
        };
        write!(f, "{}", name)
    }
}

/// The Bytes clone is moved into this by-value scope before to_vec (inlined); the clone is dropped right after
/// the copy. Whether node 115 source had a named helper here is unknown; the move is what the bytes require.
fn bytes_token(d: bytes::Bytes) -> Token {
    Token::Bytes(d.to_vec())
}
