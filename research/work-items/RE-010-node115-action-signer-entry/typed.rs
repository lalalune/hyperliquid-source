#![forbid(unsafe_code)]
// Only names and fields used by Agent and SendMultiSig are in scope.
use ethers_core::{
    types::{
        transaction::eip712::{EIP712Domain, Eip712, Eip712Error},
        H160, U256,
    },
    utils::keccak256,
};

#[repr(C)]
pub struct Agent {
    pub source: String,
    pub connection_id: [u8; 32],
    pub chain_id: U256,
}
#[repr(C, align(8))]
pub struct Word(pub [u8; 32]);
#[derive(Copy, Clone, PartialEq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
impl std::fmt::Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.pad(match self {
            Self::Local => "Local",
            Self::Sandbox => "Sandbox",
            Self::Testnet => "Testnet",
            Self::Mainnet => "Mainnet",
        })
    }
}
pub struct Send {
    pub chain_id: U256,
    pub chain: Chain,
    pub hash: Word,
    pub nonce: u64,
}

use ethers_core::{
    abi::{encode, ParamType, Token},
    types::transaction::eip712::{encode_eip712_type as field, make_type_hash},
};
impl Eip712 for Agent {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        let name = "Exchange".to_string();
        let version = "1".to_string();
        let chain_id = Some(self.chain_id);
        Ok(EIP712Domain {
            name: Some(name),
            version: Some(version),
            chain_id,
            verifying_contract: Some(H160::zero()),
            salt: None,
        })
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            "Agent".to_string(),
            &[
                ("source".to_string(), ParamType::String),
                ("connectionId".to_string(), ParamType::FixedBytes(32)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.source.clone())),
            field(Token::FixedBytes(self.connection_id.to_vec())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}
const PREFIX: &str = "HyperliquidTransaction:";
/// #115 0x41c5490, used by the SendMultiSig type builder.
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
impl Eip712 for Send {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        let name = "HyperliquidSignTransaction".to_string();
        let version = "1".to_string();
        let chain_id = Some(self.chain_id);
        Ok(EIP712Domain {
            name: Some(name),
            version: Some(version),
            chain_id,
            verifying_contract: Some(H160::zero()),
            salt: None,
        })
    }
    #[inline(never)]
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            format!("{}SendMultiSig", PREFIX),
            &[
                ("hyperliquidChain".to_string(), ParamType::String),
                (key("multi_sig_action_hash"), ParamType::FixedBytes(32)),
                (key("nonce"), ParamType::Uint(64)),
            ],
        ))
    }
    #[inline(never)]
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            field(Token::String(self.chain.to_string())),
            field(Token::FixedBytes(self.hash.0.to_vec())),
            field(Token::Uint(self.nonce.into())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// Probe names beyond the two constants passed by Send, including empty input.
pub fn check_names() {
    let convert = std::hint::black_box(key as fn(&str) -> String);
    let cases = include_str!("names.tsv");
    for row in cases.lines().skip(1) {
        let mut fields = row.split('\t');
        let input = fields.next().unwrap();
        let expected = fields.next().unwrap();
        let capacity: usize = fields.next().unwrap().parse().unwrap();
        assert!(fields.next().is_none());
        let result = convert(input);
        assert_eq!(result, expected);
        assert_eq!(result.capacity(), capacity);
    }
}
