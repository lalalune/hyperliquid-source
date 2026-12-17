//! Bundle decoding shared by the optional mempool_txs logger at 0x5a887cc
//! and the block converter at 0x4fad4a3. The execution queue and the
//! per-peer cache both retain the original transaction bytes.

use node115_base::{daily_liner::DailyLiner, time::NaiveDateTime};
use node115_nested_certificate_decision::{
    keccak::keccak256,
    recover::{Secp256k1, recover_address},
};
use serde::{Deserialize, Serialize};

mod record;
pub(crate) use record::Fixed;
pub use record::SignedAction;
use record::{Integer, Record, Signature};

/// Borrowed for one call to NvForwardIo::record_tx, before cache insertion.
pub struct MempoolTx<'a> {
    pub(super) hash: [u8; 32],
    pub(super) bytes: &'a [u8],
}

pub struct MempoolLog(DailyLiner);

fn take<'a, const N: usize>(bytes: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (part, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(part)
}

// 0x38d8420 consumes exactly one bounded span. The three action body
// decoders are separate calls from 0x38d96c0.
fn signed<'a, A>(
    mut bytes: &'a [u8],
    decode: &mut impl FnMut(u8, &'a [u8]) -> Option<A>,
) -> Option<SignedAction<A>> {
    if bytes.len() < 76 {
        return None;
    }
    let r = Integer::from_be(take(&mut bytes)?);
    let s = Integer::from_be(take(&mut bytes)?);
    let v = take::<1>(&mut bytes)?[0];
    let nonce = u64::from_be_bytes(*take(&mut bytes)?);
    let vault_address = match take::<1>(&mut bytes)?[0] {
        0 => None,
        1 => Some(Fixed(*take::<20>(&mut bytes)?)),
        _ => return None,
    };
    let is_frontend = match take::<1>(&mut bytes)?[0] {
        0 => false,
        1 => true,
        _ => return None,
    };
    let expires_after = match take::<1>(&mut bytes)?[0] {
        0 => None,
        1 => Some(u64::from_be_bytes(*take(&mut bytes)?)),
        _ => return None,
    };
    let (&kind, body) = bytes.split_first()?;
    if kind > 2 {
        return None;
    }
    let action = decode(kind, body)?;
    Some(SignedAction {
        signature: Signature { r, s, v },
        vault_address,
        action,
        is_frontend,
        nonce,
        expires_after,
    })
}

/// The successful result at 0x36ac0a3. Both replica writers keep the
/// broadcaster fields. The mempool log takes just the action list.
#[derive(Serialize)]
pub struct SignedActionBundle<A> {
    pub signed_actions: Vec<SignedAction<A>>,
    broadcaster: Fixed<20>,
    pub broadcaster_nonce: u64,
}

impl<A> SignedActionBundle<A> {
    pub fn broadcaster(&self) -> &[u8; 20] {
        &self.broadcaster.0
    }

    /// 0x36abb10. Recover the broadcaster over the entire signed prefix
    /// before handling any length or action. One bad span rejects the row.
    pub fn decode<'a>(
        bytes: &'a [u8],
        curve: &impl Secp256k1,
        mut decode: impl FnMut(u8, &'a [u8]) -> Option<A>,
    ) -> Option<Self> {
        if bytes.len() < 135 {
            return None;
        }
        let (signed_bytes, suffix) = bytes.split_last_chunk::<65>()?;
        let mut signature = *suffix;
        signature[..32].reverse();
        signature[32..64].reverse();
        let broadcaster = recover_address(curve, &signature, &keccak256(signed_bytes)).ok()?;

        let (mut bytes, nonce) = signed_bytes.split_last_chunk::<8>()?;
        let header_len = u32::from_be_bytes(*take(&mut bytes)?) as usize;
        let (header, mut payload) = bytes.split_at_checked(header_len)?;
        // 0x32679a0 consumes one value. Any remaining header bytes are
        // skipped with the declared header, independently of the payload.
        let mut decoder = rmp_serde::Deserializer::from_read_ref(header);
        decoder.set_max_depth(32);
        let lengths = Vec::<usize>::deserialize(&mut decoder).ok()?;
        let total = lengths
            .iter()
            .copied()
            .try_fold(0usize, usize::checked_add)?;
        if total > 50_000_000 || total != payload.len() {
            return None;
        }
        let mut signed_actions = Vec::new();
        for size in lengths {
            let (span, rest) = payload.split_at_checked(size)?;
            signed_actions.push(signed(span, &mut decode)?);
            payload = rest;
        }
        Some(Self {
            signed_actions,
            broadcaster: Fixed(broadcaster),
            broadcaster_nonce: u64::from_be_bytes(*nonce),
        })
    }
}

impl MempoolLog {
    /// Open once for the forwarding worker, across successive peers.
    pub fn open(
        home: &str,
        mut now: impl FnMut() -> NaiveDateTime,
        draw: impl FnOnce() -> u32,
    ) -> Self {
        let mut log = DailyLiner::open(home, "mempool_txs", &mut now, draw).into_hourly(&now());
        log.request_extra_flush();
        Self(log)
    }

    /// Supply the selected body decoder (0, 1 or 2, followed by its bytes).
    /// A failed bundle produces no log line and does not read the output clock.
    /// The callback returns the action's JSON-serializable value.
    pub fn record<'a, A: Serialize>(
        &mut self,
        tx: MempoolTx<'a>,
        curve: &impl Secp256k1,
        decode_action: impl FnMut(u8, &'a [u8]) -> Option<A>,
        now: impl FnOnce() -> NaiveDateTime,
    ) {
        if let Some(bundle) = SignedActionBundle::decode(tx.bytes, curve, decode_action) {
            let record = Record {
                tx_hash: Fixed(tx.hash),
                signed_actions: &bundle.signed_actions,
            };
            let time = now();
            self.0
                .write_line(&time, |line| serde_json::to_writer(line, &(time, record)));
        }
    }
}
