//! Object-only comparison. Never load or execute the probe. The Rust ABI imports
//! model observed helper interfaces, with opaque request storage.
use bridge::request::{AgentRequest, ContractLookup, OwnedBridgeAgent};
use global_constants::ChainName;
#[repr(C)]
pub struct Sponge {
    state: [u64; 25],
    offset: usize,
    rate: usize,
    delim: u8,
    phase: bool,
}
#[global_allocator]
static J: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
unsafe extern "Rust" {
    safe fn update(k: &mut Sponge, buf: &[u8]);
    safe fn finalize(k: Sponge, out: &mut [u8]);
    safe fn inner(request: &[u8; 144]) -> [u8; 32];
    safe fn intern(key: &str) -> u128;
    safe fn lookup(key: u128, chain: u8) -> ContractLookup;
    safe fn encode_abi(pair: &([u8; 20], [u8; 32])) -> Vec<u8>;
}
#[inline(never)]
fn encode(pair: &([u8; 20], [u8; 32])) -> Vec<u8> {
    encode_abi(pair)
}
pub struct Request([u8; 144]);
impl AgentRequest for Request {
    type Key = u128;
    fn request_hash(&self) -> [u8; 32] {
        inner(&self.0)
    }
    fn key(name: &str) -> u128 {
        intern(name)
    }
    fn lookup(key: u128, mode: u8) -> ContractLookup {
        lookup(key, mode)
    }
    fn connection_id(pair: &([u8; 20], [u8; 32])) -> [u8; 32] {
        hash(encode(pair))
    }
}

#[no_mangle]
pub fn pin() -> fn(&Request, ChainName) -> OwnedBridgeAgent {
    Request::build_agent
}
#[inline(always)]
fn hash(v: Vec<u8>) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut k = Sponge {
        state: [0; 25],
        offset: 0,
        rate: 136,
        delim: 1,
        phase: false,
    };
    update(&mut k, &v);
    finalize(k, &mut out);
    out
}
