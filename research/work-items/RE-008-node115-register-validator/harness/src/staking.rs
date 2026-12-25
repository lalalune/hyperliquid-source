//! Node 0x36c8a10: registration of a validator by a hot user. Names are descriptive.
use crate::agent::{signer, Agent};
use crate::l1_map::{Entry, L1Map};
use ed25519_consensus::{VerificationKey, VerificationKeyBytes};
use ethers_core::abi::AbiEncode;
use ethers_core::types::{H160, H256, U256};
use ethers_core::utils::keccak256;
use recover::Signature;
use std::collections::{BTreeMap, BTreeSet};

pub type Address = H160;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ValidatorKey(pub [u8; 32]);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[derive(Debug)]
#[repr(u16)]
pub enum Error {
    Empty = 0,
    Recover(anyhow::Error) = 0x7e,
    AlreadyRegistered = 0x97,
    InvalidValidator = 0x98,
    InvalidValidatorSignature = 0x9a,
    UnexpectedSigner = 0x12e,
    /// Largest variant: it makes the error 112 bytes long, the result is written through a pointer.
    Other([u64; 13]) = 0x1a1,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Registration {
    pub key_signature: ed25519_consensus::Signature,
    pub validator: ValidatorKey,
    pub signature: Signature,
    pub nonce: u64,
    pub signer: Address,
}

pub struct ValidatorState {
    pub signers: L1Map<Address, u64>,
    pub user: Address,
    pub signer: Address,
}

#[repr(C)]
pub struct Staking {
    pub head: [u64; 4],
    pub validators: L1Map<ValidatorKey, ValidatorState>,
    pub middle: [u64; 5],
    pub allowed: BTreeSet<ValidatorKey>,
}

const PREFIX: &str = "VALIDATOR_JOIN";

fn join_text(nonce: u64) -> String {
    format!("{}{}", PREFIX, nonce)
}

fn registration_hash(validator: &ValidatorKey, nonce: u64) -> H256 {
    let message = (validator.0, PREFIX.to_string(), nonce);
    keccak256(message.encode()).into()
}

fn agent(chain: Chain, connection_id: H256) -> Agent {
    Agent {
        source: if chain == Chain::Mainnet { "a" } else { "b" }.to_string(),
        connection_id,
        chain_id: U256::from(1337u64),
    }
}

impl Staking {
    #[inline(never)]
    pub fn register_validator(&mut self, user: &Address, action: &Registration, chain: Chain) -> Result<(), Error> {
        let Registration { validator, key_signature, signer: expected, signature, nonce } = *action;
        if !self.allowed.contains(&validator) {
            return Err(Error::InvalidValidator);
        }
        let key = match VerificationKey::try_from(VerificationKeyBytes::from(validator.0)) {
            Ok(key) => key,
            Err(_) => return Err(Error::InvalidValidator),
        };
        key.verify(&key_signature, &join_text(nonce).into_bytes())
            .map_err(|_| Error::InvalidValidatorSignature)?;
        let hash = registration_hash(&validator, nonce);
        let message = agent(chain, hash);
        let recovered = signer(&message, &signature).map_err(Error::Recover)?;
        // the copy of the expected address is a 20-byte stack slot that the node reserves and never uses
        if recovered != { action.signer } {
            return Err(Error::UnexpectedSigner);
        }
        let added = match self.validators.entry(validator) {
            Entry::Occupied(_) => false,
            Entry::Vacant(entry) => {
                entry.insert(ValidatorState {
                    signers: L1Map::from({
                        let mut rows = BTreeMap::new();
                        rows.insert(*user, 1u64);
                        rows
                    }),
                    user: *user,
                    signer: expected,
                });
                true
            }
        };
        if added { Ok(()) } else { Err(Error::AlreadyRegistered) }
    }
}
