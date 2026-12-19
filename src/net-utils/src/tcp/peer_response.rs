//! The #115 peer-response conversion 0x4fae2f0 (slot 0x64ebb80), which the
//! validator RPC exchange 0x59f73d0 runs on a decoded response before it
//! writes `Peer response` (RE-012-i3911-peer-response-conversion). It checks
//! that the peer returned a linked run of consensus payloads, starting at
//! the requested hash, and pairs each payload's transaction hashes with the
//! transactions. Any failed check drops the whole response.
//!
//! The payload type and its hash belong to consensus code: #115 hashes a
//! payload with 0x57e8d40 (label `Hyperliquid Consensus Payload`), which is
//! passed in here. The #115 names of the types below are unknown.

use super::ask_peer::PeerReply;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tiny_keccak::{Hasher, Keccak};

/// A 32-byte hash.
pub type Hash = [u8; 32];

/// The most payloads one response may carry: `lea -0x12d(%rax)` with the
/// `cmp`/`ja` at 0x4fae315..0x4fae323 accepts 1..=300 entries.
pub const MAX_PEER_PAYLOADS: usize = 300;

/// What the conversion reads from a payload.
pub trait LinkedPayload {
    /// The transaction hashes, the `Vec<[u8; 32]>` at payload +0x00.
    fn tx_hashes(&self) -> &[Hash];
    /// The hash the next entry must have: payload +0x68, +0x60 or +0xf0 by
    /// variant (0x4fae71e..0x4fae76b).
    fn link(&self) -> &Hash;
    /// The round checked against the floor: payload +0x50 or +0xa0 by
    /// variant (0x4fae4f4..0x4fae514).
    fn round(&self) -> u64;
}

/// One output element (0x1b0 bytes in #115): the payload (+0x000), its
/// transactions paired with their hashes (+0x178) and its hash (+0x190).
#[derive(Debug)]
pub struct VerifiedPayload<P, T> {
    pub payload: P,
    pub txs: Vec<(Hash, Arc<T>)>,
    pub hash: Hash,
}

/// Keccak-256 with the original padding: rate 0x88 and pad byte 1, set at
/// 0x4fae5f8..0x4fae604 before the absorb 0x5cda910.
pub fn keccak256(data: &[u8]) -> Hash {
    let mut keccak = Keccak::v256();
    keccak.update(data);
    let mut out = [0; 32];
    keccak.finalize(&mut out);
    out
}

/// Convert a peer's response for `want`, keeping every payload after the
/// first at or above round `floor`.
///
/// Observed in #115:
/// - a response with 0 or more than 300 entries is rejected before any
///   payload is hashed;
/// - an entry whose first word is the niche 0x8000000000000000 (`None`
///   here) ends the run: the payloads before it are returned, so a first
///   entry `None` gives an empty vector, not a rejection;
/// - each payload's hash must equal `want`, which then becomes its
///   `link()`;
/// - every payload but the first must have `round().saturating_add(1)`
///   above `floor`;
/// - the transaction count must equal the hash count, and each
///   transaction's Keccak-256 must equal its hash, in order.
pub fn convert_peer_payloads<P, T>(
    entries: Vec<Option<(P, Vec<Arc<T>>)>>,
    want: Hash,
    floor: u64,
    mut hash: impl FnMut(&P) -> Hash,
) -> Option<Vec<VerifiedPayload<P, T>>>
where
    P: LinkedPayload,
    T: AsRef<[u8]>,
{
    if !(1..=MAX_PEER_PAYLOADS).contains(&entries.len()) {
        return None;
    }
    let mut want = want;
    let mut out = Vec::new();
    for (index, (payload, txs)) in entries.into_iter().map_while(|entry| entry).enumerate() {
        let digest = hash(&payload);
        if digest != want {
            return None;
        }
        if index > 0 && payload.round().saturating_add(1) <= floor {
            return None;
        }
        let hashes = payload.tx_hashes();
        if hashes.len() != txs.len() {
            return None;
        }
        if hashes
            .iter()
            .zip(&txs)
            .any(|(expected, tx)| keccak256((**tx).as_ref()) != *expected)
        {
            return None;
        }
        let txs = hashes.iter().copied().zip(txs).collect();
        want = *payload.link();
        out.push(VerifiedPayload {
            payload,
            txs,
            hash: digest,
        });
    }
    Some(out)
}

impl<E> PeerReply<E> {
    /// The exchange output as the `Result` its caller selects on: only the
    /// response (tag 0x2e) is a success (RE-012-i3911-peer-select-ok).
    pub fn into_result(self) -> Result<Vec<E>, PeerReply<E>> {
        match self {
            PeerReply::Response(items) => Ok(items),
            other => Err(other),
        }
    }
}

/// Ask several peers at once and take the first response, as the caller of
/// the exchange, 0x5862980, does. #115 links futures-util
/// `SelectOk::poll` there (its `Vec::remove` panic Location is
/// `z_vendor/futures-util/src/future/select_ok.rs:59:37`); this is an
/// independently written future with the behaviour replayed in
/// RE-012-i3911-peer-select-ok.
///
/// On each poll the futures are polled in order; a ready one is removed and
/// dropped at once. A response ends the poll and returns the remaining
/// futures, leaving none behind; any other output is dropped and the scan
/// restarts from the first remaining future, so earlier pending ones are
/// polled again. When the last future fails, its output is the error. A
/// poll with nothing ready, or with no futures, is pending.
pub fn first_peer_response<E, F>(asks: impl IntoIterator<Item = F>) -> FirstPeerResponse<F>
where
    F: Future<Output = Result<Vec<E>, PeerReply<E>>>,
{
    FirstPeerResponse {
        inner: asks.into_iter().map(Box::pin).collect(),
    }
}

/// The future returned by [`first_peer_response`].
pub struct FirstPeerResponse<F> {
    inner: Vec<Pin<Box<F>>>,
}

impl<E, F> Future for FirstPeerResponse<F>
where
    F: Future<Output = Result<Vec<E>, PeerReply<E>>>,
{
    type Output = Result<(Vec<E>, Vec<Pin<Box<F>>>), PeerReply<E>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            let ready = self
                .inner
                .iter_mut()
                .enumerate()
                .find_map(|(index, ask)| match ask.as_mut().poll(cx) {
                    Poll::Pending => None,
                    Poll::Ready(result) => Some((index, result)),
                });
            let Some((index, result)) = ready else {
                return Poll::Pending;
            };
            drop(self.inner.remove(index));
            match result {
                Ok(items) => return Poll::Ready(Ok((items, std::mem::take(&mut self.inner)))),
                Err(error) if self.inner.is_empty() => return Poll::Ready(Err(error)),
                Err(_) => {}
            }
        }
    }
}

/// How many peers are asked at once: the take limit 2 that the only caller
/// of the producer 0x5b311b0, the consensus server future 0x5a79730, stores
/// at 0x5a7a23e (RE-012-i3911-peer-ask-producer).
pub const PEERS_ASKED: usize = 2;

/// The peers to ask, as the #115 producer 0x5b311b0 selects them: in the
/// given order, every candidate unequal to `own` (#115 compares all 20
/// bytes of its records), until `limit` are taken. Candidates equal to
/// `own` do not count towards the limit, and repeated candidates are kept.
pub fn peers_to_ask<A: PartialEq>(
    candidates: impl IntoIterator<Item = A>,
    own: &A,
    limit: usize,
) -> Vec<A> {
    candidates
        .into_iter()
        .filter(|candidate| candidate != own)
        .take(limit)
        .collect()
}

/// Ask up to [`PEERS_ASKED`] peers other than `own` and take the first
/// response, as 0x5a79730 does: the producer builds one unpolled ask per
/// selected peer, in order, and [`first_peer_response`] drives them. With no
/// peer selected there is nothing to drive and this returns `None`; #115
/// then skips the select (0x5a7a275..0x5a7a278) and takes another path.
pub fn ask_peers<A, E, F, Fut>(
    candidates: impl IntoIterator<Item = A>,
    own: &A,
    ask: F,
) -> Option<FirstPeerResponse<Fut>>
where
    A: PartialEq,
    F: FnMut(A) -> Fut,
    Fut: Future<Output = Result<Vec<E>, PeerReply<E>>>,
{
    let asks: Vec<Fut> = peers_to_ask(candidates, own, PEERS_ASKED)
        .into_iter()
        .map(ask)
        .collect();
    if asks.is_empty() {
        None
    } else {
        Some(first_peer_response(asks))
    }
}

/// The consensus error with tag 0x12, `RpcNoPeerResponse` (Err serializer
/// 0x5a72eb0, jump table 0x939740). The requester future 0x5a79730 stores
/// it when no peer was selected (0x5a7a505) and when the select ends in an
/// error (0x5a7a5d5), after dropping that error (RE-012-i3911-requester-outcome).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoPeerResponse;

/// The requester's result after [`ask_peers`] and its select: the first
/// response's payloads, or [`NoPeerResponse`] with no peer selected or when
/// every asked peer failed. The futures the select left are dropped.
pub fn requester_result<E, R>(
    selected: Option<Result<(Vec<E>, R), PeerReply<E>>>,
) -> Result<Vec<E>, NoPeerResponse> {
    match selected {
        Some(Ok((items, _left))) => Ok(items),
        Some(Err(_)) | None => Err(NoPeerResponse),
    }
}

/// The `Rpc requester response` record (label 0x93b6dd, writer 0x4e3e230
/// called at 0x5a7a772 with the node lock held). It mirrors `Peer response`:
/// a response gives its length and, unless it is empty, the hash of its last
/// payload (element +0x190; flag 1, otherwise flag 0). The error is
/// borrowed (flag 2).
#[derive(Debug, PartialEq)]
pub enum RequesterRecord<'a> {
    Response { len: usize, last: Option<&'a Hash> },
    NoPeerResponse,
}

/// The record #115 writes for `result`.
pub fn requester_record<P, T>(
    result: &Result<Vec<VerifiedPayload<P, T>>, NoPeerResponse>,
) -> RequesterRecord<'_> {
    match result {
        Ok(items) => RequesterRecord::Response {
            len: items.len(),
            last: items.last().map(|item| &item.hash),
        },
        Err(NoPeerResponse) => RequesterRecord::NoPeerResponse,
    }
}

#[cfg(test)]
mod ask_producer_115;
#[cfg(test)]
mod replay_115;
#[cfg(test)]
mod requester_outcome_115;
#[cfg(test)]
mod select_ok_115;
