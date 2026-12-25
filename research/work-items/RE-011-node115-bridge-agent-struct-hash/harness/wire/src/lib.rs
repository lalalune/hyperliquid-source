//! The EIP-712 hash of the `Agent` struct that signs an L1 action (0x14ceb60).
use ethers_core::{
    abi::{encode, ParamType, Token},
    types::{
        transaction::eip712::{encode_eip712_type, make_type_hash, EIP712Domain, Eip712, Eip712Error},
        H160, H256, U256,
    },
    utils::keccak256,
};
use std::hint::black_box;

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
    fn type_hash() -> Result<[u8; 32], Eip712Error> {
        Ok(make_type_hash(
            "Agent".to_string(),
            &[("source".to_string(), ParamType::String), ("connectionId".to_string(), ParamType::FixedBytes(32))],
        ))
    }
    fn struct_hash(&self) -> Result<[u8; 32], Eip712Error> {
        let tokens = vec![
            Token::Uint(U256::from(Self::type_hash()?)),
            encode_eip712_type(Token::String(self.source.clone())),
            encode_eip712_type(Token::FixedBytes(self.connection_id.as_bytes().to_vec())),
        ];
        Ok(keccak256(encode(&tokens)))
    }
}

/// Code whose only effect is to move the partition of this crate into codegen units. A trait method goes into
/// the unit of its self type, so the first item keeps the unit of `Vec` apart. The wrappers of the
/// pushes below get a unit of their own; the `RawVec` instances they need are placed in the unit of the hash.
mod partition {
    use super::*;
    macro_rules! ten { ($x:ident $($t:tt)*) => { $(ten!(@ $x $t);)* }; (@ $x:ident $t:tt) => { black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); }; }
    macro_rules! hundred { ($x:ident $($t:tt)*) => { $(hundred!(@ $x $t);)* }; (@ $x:ident $t:tt) => { ten!($x 0 0 0 0 0 0 0 0 0 0); }; }
    pub struct Mark(pub u64);
    pub trait Weight {
        fn weigh(x: u64);
    }
    impl Weight for Vec<Mark> {
        #[inline(never)]
        fn weigh(x: u64) {
            hundred!(x 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0);
        }
    }
    pub fn keep() {
        black_box(<Vec<Mark> as Weight>::weigh as fn(u64));
        macro_rules! rows { ($($n:literal)*) => { $(black_box((|x: &mut Vec<[u8; $n]>| x.push([0; $n])) as fn(&mut Vec<[u8; $n]>));)* }; }
        rows!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50);
    }
}

pub fn keep() {
    partition::keep();
    black_box(Agent::struct_hash as fn(&Agent) -> Result<[u8; 32], Eip712Error>);
    black_box(Agent::encode_eip712 as fn(&Agent) -> Result<[u8; 32], Eip712Error>);
}
