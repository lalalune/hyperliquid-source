//! What the #115 validator RPC exchange 0x59f73d0 returns and records once
//! its client is gone (RE-012-i3911-rpc-exchange-outcomes). The client part
//! of the exchange is `Client::exchange`. The #115 names of the types below
//! are unknown; the variant meanings are inferred from the replayed tags.

use anyhow::{Result, anyhow};
use node115_base::cadence::duration_from_seconds;
use parking_lot::Mutex;
use tokio::time::timeout;

/// The exchange deadline, stored at +0xdf8 (0x59f7523).
pub const ASK_PEER_SECONDS: f64 = 3.0;
/// The deadline label, the 8-byte `&str` at 0x4594c8 stored at +0xe00.
pub const ASK_PEER_LABEL: &str = "ask_peer";

/// The Ready output written at 0x59f8e75..0x59f8ebd. Each comment gives
/// the tag in byte 0 of the #115 value.
#[derive(Debug, PartialEq)]
pub enum PeerReply<E> {
    /// 0x2e: the converted response.
    Response(Vec<E>),
    /// 0x14: the conversion 0x4fae2f0 returned no vector.
    Unconverted,
    /// 0x11: the decoder returned no response.
    Undecoded,
    /// 0x13: an error, as text.
    Error(String),
}

/// The one record a completed exchange writes, with the node lock held.
#[derive(Debug, PartialEq)]
pub enum PeerRecord<'a, E> {
    /// `Peer timed out`, writer 0x4e40220 called at 0x59f8b0e.
    TimedOut,
    /// `Peer response`, writer 0x4e3dda0 called at 0x59f8e0a, for a
    /// response: its length and, unless it is empty, its last element
    /// (flag 1 at 0x59f8d6f, otherwise flag 0).
    Response { len: usize, last: Option<&'a E> },
    /// `Peer response` for any other output, which it borrows (flag 2 at
    /// 0x59f8d3d).
    Other(&'a PeerReply<E>),
}

/// Run `request` (the validator lookup and the client exchange) under the
/// 3.0 s `ask_peer` deadline, convert a decoded response, write one record
/// under `node` and return the output.
///
/// Order in #115: the timed future is dropped at 0x59f8a04, then the lock
/// is taken (0x59f8a8a) and the record written, and it is released before
/// the output is returned. The drop already sees the final tag, or 0x2f
/// for an elapsed deadline, one past the largest output tag. So the
/// conversion and the error text are produced inside the timed future. A
/// timeout's error is rendered to text (0x59f8b74) only after the
/// `Peer timed out` record and the unlock (0x59f8b17).
///
/// Both #115 records also carry the validator and the request, and the
/// `Peer response` path samples the clock against the start time at
/// +0xe10. `record` receives neither; a caller captures what it needs.
pub async fn ask_peer<D, E, R>(
    request: impl Future<Output = Result<Option<D>>>,
    convert: impl FnOnce(D) -> Option<Vec<E>>,
    node: &Mutex<R>,
    record: impl FnOnce(&mut R, PeerRecord<'_, E>),
) -> PeerReply<E> {
    let timed = timeout(duration_from_seconds(ASK_PEER_SECONDS), async {
        match request.await {
            Ok(Some(decoded)) => {
                convert(decoded).map_or(PeerReply::Unconverted, PeerReply::Response)
            }
            Ok(None) => PeerReply::Undecoded,
            // The client error becomes a String (anyhow Display at
            // 0x59f8806) held by the exchange error's variant 0x20, whose
            // Display 0x5aa86a0 adds the prefix (template 0x44dcc3).
            Err(error) => PeerReply::Error(format!("RPC request error: {error}")),
        }
    })
    .await;
    match timed {
        Ok(reply) => {
            let summary = match &reply {
                PeerReply::Response(items) => PeerRecord::Response {
                    len: items.len(),
                    last: items.last(),
                },
                other => PeerRecord::Other(other),
            };
            record(&mut node.lock(), summary);
            reply
        }
        Err(elapsed) => {
            let error = anyhow!("lu::timeout {ASK_PEER_LABEL}: {elapsed}");
            record(&mut node.lock(), PeerRecord::TimedOut);
            PeerReply::Error(error.to_string())
        }
    }
}

#[cfg(test)]
mod replay_115;
