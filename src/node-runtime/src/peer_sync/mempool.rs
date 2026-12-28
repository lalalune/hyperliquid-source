//! Bundle decoding shared by the optional mempool_txs logger at 0x5a887cc
//! and the block converter at 0x4fad4a3. The execution queue and the
//! per-peer cache both retain the original transaction bytes.

use node115_base::{daily_liner::DailyLiner, time::NaiveDateTime};
use node115_nested_certificate_decision::{
    keccak::keccak256,
    recover::{RecoverError, Secp256k1, recover_address},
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

/// The first failure of 0x36abb10 or its record reader 0x38d8420.
/// The body decoder owns the detail of a refusal after selector dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleDecodeError<E> {
    TooShort,
    Recovery(RecoverError),
    Framing,
    Header,
    LengthMismatch,
    VaultFlag(u8),
    FrontendFlag(u8),
    ExpiryFlag(u8),
    Selector(u8),
    Body(E),
}

impl<E> BundleDecodeError<E> {
    pub fn tag(&self, body_tag: impl FnOnce(&E) -> u16) -> u16 {
        match self {
            Self::TooShort => 0x8a,
            Self::Recovery(_) => 0x7e,
            Self::Framing => 0x8b,
            Self::Header => 0xc0,
            Self::LengthMismatch => 0x8c,
            Self::VaultFlag(_) => 0x8d,
            Self::FrontendFlag(_) => 0x8e,
            Self::ExpiryFlag(_) => 0x8f,
            Self::Selector(_) => 0xb2,
            Self::Body(err) => body_tag(err),
        }
    }
}

fn take<'a, const N: usize>(bytes: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (part, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(part)
}

// 0x38d8420 consumes exactly one bounded span. The three action body
// decoders are separate calls from 0x38d96c0.
fn signed<'a, A, E>(
    mut bytes: &'a [u8],
    decode: &mut impl FnMut(u8, &'a [u8]) -> Result<A, E>,
) -> Result<SignedAction<A>, BundleDecodeError<E>> {
    use BundleDecodeError::*;
    if bytes.len() < 76 {
        return Err(TooShort);
    }
    let r = Integer::from_be(take(&mut bytes).ok_or(Framing)?);
    let s = Integer::from_be(take(&mut bytes).ok_or(Framing)?);
    let v = take::<1>(&mut bytes).ok_or(Framing)?[0];
    let nonce = u64::from_be_bytes(*take(&mut bytes).ok_or(Framing)?);
    let vault_address = match take::<1>(&mut bytes).ok_or(Framing)?[0] {
        0 => None,
        1 => Some(Fixed(*take::<20>(&mut bytes).ok_or(Framing)?)),
        bad => return Err(VaultFlag(bad)),
    };
    let is_frontend = match take::<1>(&mut bytes).ok_or(Framing)?[0] {
        0 => false,
        1 => true,
        bad => return Err(FrontendFlag(bad)),
    };
    let expires_after = match take::<1>(&mut bytes).ok_or(Framing)?[0] {
        0 => None,
        1 => Some(u64::from_be_bytes(*take(&mut bytes).ok_or(Framing)?)),
        bad => return Err(ExpiryFlag(bad)),
    };
    let (&kind, body) = bytes.split_first().ok_or(Framing)?;
    if kind > 2 {
        return Err(Selector(kind));
    }
    let action = decode(kind, body).map_err(Body)?;
    Ok(SignedAction {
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
        Self::try_decode(bytes, curve, |kind, body| decode(kind, body).ok_or(())).ok()
    }

    /// Preserve the refusal and any bad flag byte for callers that inspect
    /// the wire. The replay and logging paths drop the entire failed bundle.
    pub fn try_decode<'a, E>(
        bytes: &'a [u8],
        curve: &impl Secp256k1,
        mut decode: impl FnMut(u8, &'a [u8]) -> Result<A, E>,
    ) -> Result<Self, BundleDecodeError<E>> {
        use BundleDecodeError::*;
        if bytes.len() < 135 {
            return Err(TooShort);
        }
        let (signed_bytes, suffix) = bytes.split_last_chunk::<65>().ok_or(Framing)?;
        let mut signature = *suffix;
        signature[..32].reverse();
        signature[32..64].reverse();
        let broadcaster =
            recover_address(curve, &signature, &keccak256(signed_bytes)).map_err(Recovery)?;

        let (mut bytes, nonce) = signed_bytes.split_last_chunk::<8>().ok_or(Framing)?;
        let header_len = u32::from_be_bytes(*take(&mut bytes).ok_or(Framing)?) as usize;
        let (header, mut payload) = bytes.split_at_checked(header_len).ok_or(Framing)?;
        // 0x32679a0 consumes one value. Any remaining header bytes are
        // skipped with the declared header, independently of the payload.
        let mut decoder = rmp_serde::Deserializer::from_read_ref(header);
        decoder.set_max_depth(32);
        let lengths = Vec::<usize>::deserialize(&mut decoder).map_err(|_| Header)?;
        let total = lengths
            .iter()
            .copied()
            .try_fold(0usize, usize::checked_add)
            .ok_or(Framing)?;
        if total > 50_000_000 {
            return Err(Framing);
        }
        if total != payload.len() {
            return Err(LengthMismatch);
        }
        let mut signed_actions = Vec::new();
        for size in lengths {
            let (span, rest) = payload.split_at_checked(size).ok_or(Framing)?;
            signed_actions.push(signed(span, &mut decode)?);
            payload = rest;
        }
        Ok(Self {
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
