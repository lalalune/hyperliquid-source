//! The typed "Agent" message that a wallet signs for an action hash.
use anyhow::Result;
use ethers_core::{
    abi::{encode, ParamType, Token},
    types::{
        transaction::eip712::{
            encode_eip712_type as field, make_type_hash, EIP712Domain, Eip712, Eip712Error,
        },
        H160, H256, U256,
    },
    utils::keccak256,
};
use recover::{curve, Signature};

pub struct Agent {
    pub source: String,
    pub connection_id: H256,
    pub chain_id: U256,
}

impl Eip712 for Agent {
    type Error = Eip712Error;
    fn domain(&self) -> Result<EIP712Domain, Eip712Error> {
        Ok(EIP712Domain {
            name: Some("Exchange".to_string()),
            version: Some("1".to_string()),
            chain_id: Some(self.chain_id),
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
            field(Token::FixedBytes(self.connection_id.0.to_vec())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

pub trait Typed: Eip712 {
    #[inline(never)]
    fn digest(&self) -> Result<H256, Eip712Error> {
        let hash = self
            .encode_eip712()
            .map_err(|e| Eip712Error::Message(e.to_string()))?;
        Ok(hash.into())
    }
}
impl Typed for Agent {}

pub fn signer<T: Typed>(message: &T, signature: &Signature) -> Result<H160> {
    let digest = message.digest()?;
    curve(signature, digest.0)
}
