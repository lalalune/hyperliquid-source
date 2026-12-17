use std::str::FromStr;
use base::wallet_from_key;
use ecore::{Wallet, H256};

pub fn wallet(key: Option<String>) -> Wallet {
    let key = key.expect("no wallet key provided");
    let key = H256::from_str(&key).expect("could not parse wallet key");
    wallet_from_key(&key)
        .expect("invalid wallet key")
}

pub fn other(key: &H256) -> Wallet {
    wallet_from_key(key).unwrap()
}
