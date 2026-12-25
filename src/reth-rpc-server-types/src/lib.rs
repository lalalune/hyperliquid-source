#![forbid(unsafe_code)]
//! Independently authored Rust reconstruction of Hyperliquid node #115
//! `z_forks/reth-rpc-server-types` (target SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Covers the observed `#115` source path `src/result.rs`
//! (`0x5bda990..0x5bdaabd`, `rpc_err`, `result.rs:143:18`).

pub mod result;

pub use result::{
    encode_prefixed, internal_rpc_err, invalid_params_rpc_err, method_not_found_rpc_err, rpc_err,
    to_raw_value, to_rpc_result, ErrorObjectOwned, RawJsonValue, RpcResult,
    INTERNAL_ERROR_CODE, INVALID_PARAMS_CODE, METHOD_NOT_FOUND_CODE,
};
