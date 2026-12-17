// RE-005 / #3912 driver: struct hash (stdout), encode_eip712 digest (stderr) and, for the 20 single-signer actions, the digest wrapper. MIT licensed.
use ethers_core::types::{transaction::eip712::{Eip712, Eip712Error}, H160, U256};
use std::hint::black_box;
use typed::*;

/// Signing digest of one single-signer action, with the Eip712Error rendered as a String.
#[inline(never)]
fn digest<T: Eip712<Error = Eip712Error>>(t: &T) -> Result<[u8; 32], String> {
    let h = t.encode_eip712().map_err(|e| e.to_string())?;
    Ok(h)
}

fn main() {
    // Build device, not recovered source: a reserve with another element layout keeps the shared
    // RawVec reserve helper generic over its layout arguments, as in node 115.
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(7));
    black_box(&words);
    {
        let v = A43cea10 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), wei: 5, nonce: 5 };
        let h = black_box(<A43cea10 as Eip712>::struct_hash as fn(&A43cea10) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43cea10 as Eip712>::encode_eip712 as fn(&A43cea10) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43cea10 {:?}", e);
        println!("0x43cea10 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43cf850 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), destination: "s".to_string(), source_dex: "s".to_string(), destination_dex: "s".to_string(), token: "s".to_string(), amount: "s".to_string(), from_sub_account: "s".to_string(), nonce: 5 };
        let h = black_box(<A43cf850 as Eip712>::struct_hash as fn(&A43cf850) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43cf850 as Eip712>::encode_eip712 as fn(&A43cf850) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43cf850 {:?}", e);
        println!("0x43cf850 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d0740 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), title: "s".to_string(), description: "s".to_string(), category: ProposalCategory::Ecosystem, nonce: 5 };
        let h = black_box(<A43d0740 as Eip712>::struct_hash as fn(&A43d0740) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d0740 as Eip712>::encode_eip712 as fn(&A43d0740) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43d0740 {:?}", e);
        println!("0x43d0740 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d1c50 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), extend_long_term_staking: true, nonce: 5 };
        let h = black_box(<A43d1c50 as Eip712>::struct_hash as fn(&A43d1c50) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d1c50 as Eip712>::encode_eip712 as fn(&A43d1c50) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43d1c50 {:?}", e);
        println!("0x43d1c50 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d2680 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, id: Word([7; 32]), choice: VoteChoice::No, nonce: 5 };
        let h = black_box(<A43d2680 as Eip712>::struct_hash as fn(&A43d2680) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d2680 as Eip712>::encode_eip712 as fn(&A43d2680) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43d2680> as fn(&A43d2680) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43d2680 {:?}", e);
        println!("0x43d2680 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d3130 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, destination: "s".to_string(), amount: "s".to_string(), time: 5 };
        let h = black_box(<A43d3130 as Eip712>::struct_hash as fn(&A43d3130) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d3130 as Eip712>::encode_eip712 as fn(&A43d3130) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43d3130> as fn(&A43d3130) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43d3130 {:?}", e);
        println!("0x43d3130 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d3c70 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), agent_address: H160::repeat_byte(1), agent_name: Some("s".to_string()), nonce: 5 };
        let h = black_box(<A43d3c70 as Eip712>::struct_hash as fn(&A43d3c70) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d3c70 as Eip712>::encode_eip712 as fn(&A43d3c70) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43d3c70 {:?}", e);
        println!("0x43d3c70 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d4a40 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), validator: H160::repeat_byte(1), wei: 5, is_undelegate: true, nonce: 5 };
        let h = black_box(<A43d4a40 as Eip712>::struct_hash as fn(&A43d4a40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d4a40 as Eip712>::encode_eip712 as fn(&A43d4a40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43d4a40 {:?}", e);
        println!("0x43d4a40 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d5840 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, wei: 5, nonce: 5 };
        let h = black_box(<A43d5840 as Eip712>::struct_hash as fn(&A43d5840) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d5840 as Eip712>::encode_eip712 as fn(&A43d5840) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43d5840> as fn(&A43d5840) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43d5840 {:?}", e);
        println!("0x43d5840 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d6220 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, destination: "s".to_string(), token: "s".to_string(), amount: "s".to_string(), time: 5 };
        let h = black_box(<A43d6220 as Eip712>::struct_hash as fn(&A43d6220) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d6220 as Eip712>::encode_eip712 as fn(&A43d6220) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43d6220> as fn(&A43d6220) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43d6220 {:?}", e);
        println!("0x43d6220 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d7170 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, destination: "s".to_string(), amount: "s".to_string(), time: 5 };
        let h = black_box(<A43d7170 as Eip712>::struct_hash as fn(&A43d7170) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d7170 as Eip712>::encode_eip712 as fn(&A43d7170) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43d7170> as fn(&A43d7170) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43d7170 {:?}", e);
        println!("0x43d7170 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d8140 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, wei: 5, nonce: 5 };
        let h = black_box(<A43d8140 as Eip712>::struct_hash as fn(&A43d8140) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d8140 as Eip712>::encode_eip712 as fn(&A43d8140) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43d8140> as fn(&A43d8140) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43d8140 {:?}", e);
        println!("0x43d8140 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d8a10 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), user: H160::repeat_byte(1), is_finalize: true, nonce: 5 };
        let h = black_box(<A43d8a10 as Eip712>::struct_hash as fn(&A43d8a10) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d8a10 as Eip712>::encode_eip712 as fn(&A43d8a10) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43d8a10 {:?}", e);
        println!("0x43d8a10 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43d98a0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, destination: "s".to_string(), source_dex: "s".to_string(), destination_dex: "s".to_string(), token: "s".to_string(), amount: "s".to_string(), from_sub_account: "s".to_string(), nonce: 5 };
        let h = black_box(<A43d98a0 as Eip712>::struct_hash as fn(&A43d98a0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43d98a0 as Eip712>::encode_eip712 as fn(&A43d98a0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43d98a0> as fn(&A43d98a0) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43d98a0 {:?}", e);
        println!("0x43d98a0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43da950 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), amount: "s".to_string(), to_perp: true, nonce: 5 };
        let h = black_box(<A43da950 as Eip712>::struct_hash as fn(&A43da950) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43da950 as Eip712>::encode_eip712 as fn(&A43da950) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43da950 {:?}", e);
        println!("0x43da950 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43db410 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), max_fee_rate: "s".to_string(), builder: H160::repeat_byte(1), nonce: 5 };
        let h = black_box(<A43db410 as Eip712>::struct_hash as fn(&A43db410) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43db410 as Eip712>::encode_eip712 as fn(&A43db410) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x43db410 {:?}", e);
        println!("0x43db410 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A43dbfa0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, title: "s".to_string(), description: "s".to_string(), category: ProposalCategory::Ecosystem, nonce: 5 };
        let h = black_box(<A43dbfa0 as Eip712>::struct_hash as fn(&A43dbfa0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A43dbfa0 as Eip712>::encode_eip712 as fn(&A43dbfa0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A43dbfa0> as fn(&A43dbfa0) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x43dbfa0 {:?}", e);
        println!("0x43dbfa0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A44274e0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), user: H160::repeat_byte(1), enabled: true, nonce: 5 };
        let h = black_box(<A44274e0 as Eip712>::struct_hash as fn(&A44274e0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A44274e0 as Eip712>::encode_eip712 as fn(&A44274e0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x44274e0 {:?}", e);
        println!("0x44274e0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4427f40 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), user: H160::repeat_byte(1), abstraction: fields::Abstraction::Disabled, nonce: 5 };
        let h = black_box(<A4427f40 as Eip712>::struct_hash as fn(&A4427f40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4427f40 as Eip712>::encode_eip712 as fn(&A4427f40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x4427f40 {:?}", e);
        println!("0x4427f40 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A44290c0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), token: "s".to_string(), amount: "s".to_string(), source_dex: "s".to_string(), destination_recipient: "s".to_string(), address_encoding: AddressEncoding::Base58, destination_chain_id: 7, gas_limit: 5, data: bytes::Bytes::from_static(&[1, 2]), nonce: 5 };
        let h = black_box(<A44290c0 as Eip712>::struct_hash as fn(&A44290c0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A44290c0 as Eip712>::encode_eip712 as fn(&A44290c0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x44290c0 {:?}", e);
        println!("0x44290c0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4429e40 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), user: H160::repeat_byte(1), enabled: true, nonce: 5 };
        let h = black_box(<A4429e40 as Eip712>::struct_hash as fn(&A4429e40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4429e40 as Eip712>::encode_eip712 as fn(&A4429e40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x4429e40 {:?}", e);
        println!("0x4429e40 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A442a730 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, extend_long_term_staking: true, nonce: 5 };
        let h = black_box(<A442a730 as Eip712>::struct_hash as fn(&A442a730) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A442a730 as Eip712>::encode_eip712 as fn(&A442a730) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A442a730> as fn(&A442a730) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x442a730 {:?}", e);
        println!("0x442a730 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A442b7a0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, agent_address: H160::repeat_byte(1), agent_name: Some("s".to_string()), nonce: 5 };
        let h = black_box(<A442b7a0 as Eip712>::struct_hash as fn(&A442b7a0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A442b7a0 as Eip712>::encode_eip712 as fn(&A442b7a0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A442b7a0> as fn(&A442b7a0) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x442b7a0 {:?}", e);
        println!("0x442b7a0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A442c0d0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), signers: "s".to_string(), nonce: 5 };
        let h = black_box(<A442c0d0 as Eip712>::struct_hash as fn(&A442c0d0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A442c0d0 as Eip712>::encode_eip712 as fn(&A442c0d0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x442c0d0 {:?}", e);
        println!("0x442c0d0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A442ca30 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, validator: H160::repeat_byte(1), wei: 5, is_undelegate: true, nonce: 5 };
        let h = black_box(<A442ca30 as Eip712>::struct_hash as fn(&A442ca30) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A442ca30 as Eip712>::encode_eip712 as fn(&A442ca30) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A442ca30> as fn(&A442ca30) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x442ca30 {:?}", e);
        println!("0x442ca30 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A44372e0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, user: H160::repeat_byte(1), is_finalize: true, nonce: 5 };
        let h = black_box(<A44372e0 as Eip712>::struct_hash as fn(&A44372e0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A44372e0 as Eip712>::encode_eip712 as fn(&A44372e0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A44372e0> as fn(&A44372e0) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x44372e0 {:?}", e);
        println!("0x44372e0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4437d50 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, amount: "s".to_string(), to_perp: true, nonce: 5 };
        let h = black_box(<A4437d50 as Eip712>::struct_hash as fn(&A4437d50) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4437d50 as Eip712>::encode_eip712 as fn(&A4437d50) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A4437d50> as fn(&A4437d50) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x4437d50 {:?}", e);
        println!("0x4437d50 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4438640 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), trading_user: H160::repeat_byte(1), nonce: 5 };
        let h = black_box(<A4438640 as Eip712>::struct_hash as fn(&A4438640) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4438640 as Eip712>::encode_eip712 as fn(&A4438640) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x4438640 {:?}", e);
        println!("0x4438640 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4438f80 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, max_fee_rate: "s".to_string(), builder: H160::repeat_byte(1), nonce: 5 };
        let h = black_box(<A4438f80 as Eip712>::struct_hash as fn(&A4438f80) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4438f80 as Eip712>::encode_eip712 as fn(&A4438f80) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A4438f80> as fn(&A4438f80) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x4438f80 {:?}", e);
        println!("0x4438f80 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A443a170 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, token: "s".to_string(), amount: "s".to_string(), source_dex: "s".to_string(), destination_recipient: "s".to_string(), address_encoding: AddressEncoding::Base58, destination_chain_id: 7, gas_limit: 5, data: bytes::Bytes::from_static(&[1, 2]), nonce: 5 };
        let h = black_box(<A443a170 as Eip712>::struct_hash as fn(&A443a170) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A443a170 as Eip712>::encode_eip712 as fn(&A443a170) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A443a170> as fn(&A443a170) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x443a170 {:?}", e);
        println!("0x443a170 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A443ad00 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, user: H160::repeat_byte(1), enabled: true, nonce: 5 };
        let h = black_box(<A443ad00 as Eip712>::struct_hash as fn(&A443ad00) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A443ad00 as Eip712>::encode_eip712 as fn(&A443ad00) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A443ad00> as fn(&A443ad00) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x443ad00 {:?}", e);
        println!("0x443ad00 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A443b560 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, user: H160::repeat_byte(1), abstraction: fields::Abstraction::Disabled, nonce: 5 };
        let h = black_box(<A443b560 as Eip712>::struct_hash as fn(&A443b560) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A443b560 as Eip712>::encode_eip712 as fn(&A443b560) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A443b560> as fn(&A443b560) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x443b560 {:?}", e);
        println!("0x443b560 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A443bec0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, user: H160::repeat_byte(1), enabled: true, nonce: 5 };
        let h = black_box(<A443bec0 as Eip712>::struct_hash as fn(&A443bec0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A443bec0 as Eip712>::encode_eip712 as fn(&A443bec0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A443bec0> as fn(&A443bec0) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x443bec0 {:?}", e);
        println!("0x443bec0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A443ccc0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, signers: "s".to_string(), nonce: 5 };
        let h = black_box(<A443ccc0 as Eip712>::struct_hash as fn(&A443ccc0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A443ccc0 as Eip712>::encode_eip712 as fn(&A443ccc0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A443ccc0> as fn(&A443ccc0) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x443ccc0 {:?}", e);
        println!("0x443ccc0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A443db40 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, trading_user: H160::repeat_byte(1), nonce: 5 };
        let h = black_box(<A443db40 as Eip712>::struct_hash as fn(&A443db40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A443db40 as Eip712>::encode_eip712 as fn(&A443db40) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let w = black_box(digest::<A443db40> as fn(&A443db40) -> Result<[u8; 32], String>)(&v).unwrap();
        assert_eq!(w, e);
        eprintln!("0x443db40 {:?}", e);
        println!("0x443db40 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A45001d0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), id: Word([7; 32]), choice: VoteChoice::No, nonce: 5 };
        let h = black_box(<A45001d0 as Eip712>::struct_hash as fn(&A45001d0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A45001d0 as Eip712>::encode_eip712 as fn(&A45001d0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x45001d0 {:?}", e);
        println!("0x45001d0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4500d70 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), destination: "s".to_string(), amount: "s".to_string(), time: 5 };
        let h = black_box(<A4500d70 as Eip712>::struct_hash as fn(&A4500d70) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4500d70 as Eip712>::encode_eip712 as fn(&A4500d70) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x4500d70 {:?}", e);
        println!("0x4500d70 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4502020 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), wei: 5, nonce: 5 };
        let h = black_box(<A4502020 as Eip712>::struct_hash as fn(&A4502020) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4502020 as Eip712>::encode_eip712 as fn(&A4502020) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x4502020 {:?}", e);
        println!("0x4502020 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A45030d0 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), destination: "s".to_string(), token: "s".to_string(), amount: "s".to_string(), time: 5 };
        let h = black_box(<A45030d0 as Eip712>::struct_hash as fn(&A45030d0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A45030d0 as Eip712>::encode_eip712 as fn(&A45030d0) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x45030d0 {:?}", e);
        println!("0x45030d0 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
    {
        let v = A4503e70 { chain_id: U256::from(42161u64), chain: Chain::Mainnet, payload_multi_sig_user: H160::repeat_byte(1), outer_signer: H160::repeat_byte(1), destination: "s".to_string(), amount: "s".to_string(), time: 5 };
        let h = black_box(<A4503e70 as Eip712>::struct_hash as fn(&A4503e70) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        let e = black_box(<A4503e70 as Eip712>::encode_eip712 as fn(&A4503e70) -> Result<[u8; 32], Eip712Error>)(&v).unwrap();
        eprintln!("0x4503e70 {:?}", e);
        println!("0x4503e70 {}", h.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
}
