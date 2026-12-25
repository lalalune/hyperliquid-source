//! Which JSON-RPC requests node #115 runs, and what it answers to the others.
//!
//! The router `0x2e38640` first checks that the text is JSON (`0x1d78040`), then
//! reads a complete request (`0x1d78410`). If that fails it reads only the `id`
//! (`0x1d782c0`) and answers "Invalid request" to it, or to null. There is no
//! path without an answer, so a request without an `id` is refused as well.
//! The cases are in `research/work-items/RE-011-node115-request-admission`.

use crate::handlers::MSG_INVALID_REQUEST;
use crate::method_router::JSONRPC_INVALID_REQUEST;

/// More elements than this are refused (`0x2e3d86a`).
pub const MAX_BATCH_REQUESTS: usize = 20;

/// Code and message of that refusal (`0x2f1e9b0`).
pub const JSONRPC_BATCH_TOO_LARGE: i32 = -32010;
pub const MSG_BATCH_TOO_LARGE: &str = "The batch request was too large";

/// A member of the request object that the router reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Member {
    /// `jsonrpc`, and whether it is the string "2.0".
    Version(bool),
    /// `id` as JSON if it is a string, an unsigned 64-bit integer or null.
    Id(Option<String>),
    /// `method`, and whether it is a string.
    Method(bool),
    /// `params` can be any JSON value here.
    Params,
}

/// `Err` has the whole reply to a request that does not run.
pub fn admit(members: impl IntoIterator<Item = Member>) -> Result<(), String> {
    let [mut versions, mut ids, mut methods, mut params] = [0; 4];
    let (mut valid, mut reply_to) = (true, None);
    for member in members {
        match member {
            Member::Version(ok) => (versions, valid) = (versions + 1, valid && ok),
            Member::Id(id) => (ids, reply_to) = (ids + 1, id),
            Member::Method(ok) => (methods, valid) = (methods + 1, valid && ok),
            Member::Params => params += 1,
        }
    }
    // The second reader refuses a repeated `id` too.
    let id = reply_to.filter(|_| ids == 1);
    if valid && id.is_some() && (versions, methods) == (1, 1) && params <= 1 {
        return Ok(());
    }
    Err(invalid_request(id.as_deref().unwrap_or("null")))
}

/// The reply to a batch of a size that does not run.
pub fn refused_batch(len: usize) -> Option<String> {
    match len {
        0 => Some(invalid_request("null")),
        1..=MAX_BATCH_REQUESTS => None,
        _ => Some(format!(
            r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":{JSONRPC_BATCH_TOO_LARGE},"message":"{MSG_BATCH_TOO_LARGE}","data":"Exceeded max limit of {MAX_BATCH_REQUESTS}"}}}}"#
        )),
    }
}

pub fn invalid_request(id_json: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_json},"error":{{"code":{JSONRPC_INVALID_REQUEST},"message":"{MSG_INVALID_REQUEST}"}}}}"#
    )
}
