#![no_std]
use node115_gossip_rpc_request::decode_prefix;
pub use node115_gossip_rpc_request::{Error, ReadError, Request};

/// Decode from a fresh limited reader, as in the three request calls in
/// node #115 at 0x4e4a1e0. The success count measures wire bytes, including
/// nonminimal widths. Errors expose no count, even after partial consumption.
/// Use `decode_prefix` for cursor and charge diagnostics.
pub fn decode_from_slice(input: &[u8], limit: u64) -> Result<(Request, usize), Error> {
    let outcome = decode_prefix(input, Some(limit), 0);
    outcome
        .result
        .map(|request| (request, input.len() - outcome.remaining.len()))
}
