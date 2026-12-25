//! The typed signature over the hash of an action. Callees that other packets rebuild are stand-ins with the observed
//! signature; their bodies are no claim.
use crate::{Address, Key, Signature};
use std::hint::black_box;
use tiny_keccak::{Hasher, Keccak};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

pub struct Hash(pub Key);
impl From<Key> for Hash {
    #[inline]
    fn from(bytes: Key) -> Self {
        Hash(bytes)
    }
}

/// One-word error with a destructor, `anyhow::Error` in the node.
pub struct Fault(std::ptr::NonNull<u8>);
impl Drop for Fault {
    #[inline]
    fn drop(&mut self) {
        fault_drop(self)
    }
}
pub struct HashError(#[allow(dead_code)] [u64; 3]);

#[repr(C)]
pub struct Agent {
    source: String,
    connection_id: Hash,
    chain_id: [u64; 4],
}

#[allow(improper_ctypes)]
unsafe extern "Rust" {
    safe fn fault_drop(fault: &mut Fault);
    /// 0x1536a90, compact signature recovery.
    safe fn recover(signature: &Signature, digest: Key) -> Result<Address, Fault>;
    safe fn opaque(x: *const u8) -> usize;
}

/// 0x44e6980, the ABI encoding of (string, uint64, uint64).
#[inline(never)]
pub fn encode(mut message: (String, u64, u64)) -> Vec<u8> {
    black_box(&mut message);
    black_box(Vec::new())
}

/// 0x46e1cb0, the EIP-712 digest of the agent.
#[inline(never)]
pub fn typed_digest(agent: &Agent) -> Result<Key, HashError> {
    opaque((&raw const *agent).cast());
    black_box(Err(HashError([0; 3])))
}

/// 0x4303490.
impl From<HashError> for Fault {
    #[inline(never)]
    fn from(error: HashError) -> Fault {
        opaque((&raw const error).cast());
        black_box(Fault(std::ptr::NonNull::dangling()))
    }
}

#[inline]
pub fn keccak256<T: AsRef<[u8]>>(bytes: T) -> Key {
    let mut output = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes.as_ref());
    hasher.finalize(&mut output);
    output
}

#[inline]
pub fn action_hash(epoch: u64, nonce: u64) -> Key {
    let message = ("forceIncreaseEpoch".to_string(), epoch, nonce);
    keccak256(encode(message))
}

#[inline]
fn word(x: u64) -> [u64; 4] {
    let mut words = [0; 4];
    words[0] = x;
    words
}

/// Not inline: the caller's unit gets it at link time.
pub fn agent(chain: Chain, connection_id: Hash) -> Agent {
    let source = if chain == Chain::Mainnet { "a" } else { "b" }.to_string();
    Agent { source, connection_id, chain_id: word(1337) }
}

pub fn signer(signature: &Signature, agent: &Agent) -> Result<Address, Fault> {
    let digest = typed_digest(agent)?;
    recover(signature, digest)
}
