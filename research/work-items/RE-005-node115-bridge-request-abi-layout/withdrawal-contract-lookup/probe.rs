use node115_bridge_request_abi::WithdrawalTracker;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut input = data.as_slice();
    let mut out = io::BufWriter::new(io::stdout().lock());
    while !input.is_empty() {
        let mode = input[0];
        let mut registry = BTreeMap::new();
        let count = u16::from_le_bytes(input[1..3].try_into().unwrap()) as usize;
        input = &input[3..];
        for _ in 0..count {
            let key = u128::from_le_bytes(input[1..17].try_into().unwrap());
            let address: [u8; 20] = input[17..37].try_into().unwrap();
            let entries = registry.entry(input[0]).or_insert_with(BTreeMap::new);
            assert!(entries.insert(key, address).is_none());
            input = &input[37..];
        }
        let mut image = [0xa5; 21];
        let result = WithdrawalTracker::withdrawal_contract(mode, &registry);
        image[0] = u8::from(result.is_some());
        if let Some(address) = result {
            image[1..].copy_from_slice(&address);
        }
        out.write_all(&image).unwrap();
    }
}
