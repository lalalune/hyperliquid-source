//! Check the locked dependency separately from the project implementation.
use ethers_core::types::{transaction::eip712::EIP712Domain, Address, U256};

fn field(s: &str) -> Option<Vec<u8>> {
    (s != "-").then(|| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    })
}

fn main() {
    let mut total = 0;
    for line in include_str!("domains.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let domain = EIP712Domain {
            name: field(f[1]).map(|v| String::from_utf8(v).unwrap()),
            version: field(f[2]).map(|v| String::from_utf8(v).unwrap()),
            chain_id: field(f[3]).map(|v| U256::from_big_endian(&v)),
            verifying_contract: field(f[4]).map(|v| Address::from_slice(&v)),
            salt: field(f[5]).map(|v| v.try_into().unwrap()),
        };
        assert_eq!(domain.separator().as_slice(), field(f[8]).unwrap());
        total += 1;
    }
    assert_eq!(total, 118);
    println!("ethers-core 2.0.14 matched {total} separators");
}
