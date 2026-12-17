use serde::de::DeserializeOwned;
use std::fmt::Debug;

fn p<T: DeserializeOwned + Debug>(s: &str) {
    match serde_json::from_str::<T>(s) {
        Ok(v) => println!("{:?}", v),
        Err(e) => println!("{}", e),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let s = a.get(1).map(String::as_str).unwrap_or("{}");
    p::<alloy_rpc_types_eth::state::AccountOverride>(s);
    p::<alloy_rpc_types_eth::BlockOverrides>(s);
    p::<alloy_rpc_types_eth::TransactionRequest>(s);
    p::<alloy_rpc_types_eth::Filter>(s);
    p::<alloy_rpc_types_eth::Index>(s);
    p::<alloy_rpc_types_eth::Log>(s);
    p::<alloy_eips::BlockId>(s);
    p::<alloy_eips::eip4895::Withdrawal>(s);
    p::<alloy_eips::eip2930::AccessList>(s);
    p::<alloy_eips::eip2930::AccessListItem>(s);
    p::<alloy_consensus::Header>(s);
    p::<alloy_primitives::LogData>(s);
    p::<alloy_primitives::Signature>(s);
    p::<alloy_primitives::Bytes>(s);
}
