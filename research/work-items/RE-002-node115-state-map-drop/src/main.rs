#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use alloy_primitives::{map::HashMap, Bytes, B256, U256};

/// Account override shape seen in node 115: balance, nonce, code and two storage maps
/// (std HashMap with the 8-byte alloy-primitives default hasher, 64-byte entries).
pub struct StateOverrideAccount {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<Bytes>,
    pub state: Option<HashMap<B256, B256>>,
    pub state_diff: Option<HashMap<B256, B256>>,
}

fn slots(s: &str) -> Option<HashMap<B256, B256>> {
    if s.len() > 3 {
        let mut m = HashMap::default();
        m.insert(B256::ZERO, B256::with_last_byte(s.len() as u8));
        Some(m)
    } else {
        None
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let v: Vec<StateOverrideAccount> = args
        .iter()
        .map(|s| StateOverrideAccount {
            balance: None,
            nonce: Some(s.len() as u64),
            code: Some(Bytes::from(s.clone().into_bytes())),
            state: slots(s),
            state_diff: slots(s),
        })
        .collect();
    println!("{}", std::hint::black_box(v).len());
}
