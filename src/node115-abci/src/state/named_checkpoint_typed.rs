//! Strict, partial decoding of the #115 named MessagePack checkpoint.
//!
//! The ordinary file reader accepts more layouts and spellings. Here a decoded
//! field must reproduce **its own bytes** with the named writer. Only the
//! separately listed opaque fields retain slices of the input. They have been
//! framed as MessagePack values but their contents have not been validated.
//! See RE-009-node115-abci-typed-checkpoint for the two writer replays.
use std::fmt;

use super::named_checkpoint::{CheckpointField as Field, encode_named_checkpoint};
use super::state_file::{StateFile, StateFileError, read_state_file};
use super::state_gas_auctions::{EXCHANGE_GAS_AUCTIONS, GasAuction, read_gas_auctions};
use super::state_guards::{
    EXCHANGE_BUCKET_GUARDS, EXCHANGE_ERR_DUR_GUARD, GuardError, Guards, read_guards,
};
use super::state_maps::{UserMaps, read_user_maps};
use super::state_records::{Records, read_records};
use super::state_scalars::{Codec, EXCHANGE_SCALARS, Scalar, read_scalars};
use super::state_times::{EXCHANGE_TIMES, read_times};
use super::state_trackers::{Float, Seconds, Trackers, read_trackers};
use node115_checkpoint_clock_text::time_producer::DateTime;

// The existing stand-alone Context encoder has no external dependencies.
#[path = "../../../node115-context-encoder/src/lib.rs"]
pub mod context;
// Reuse the existing #115 ExchangeMisc reader with its own unpacked types.
pub mod exchange;
#[path = "../../../node115-assets/src/exchange_misc.rs"]
pub mod exchange_misc;
mod locus;
mod wire;
pub use locus::{Hcm, Locus, LocusMisc, Restriction};
use wire::{Encode, Writer};

/// Locus values without a codec. The empty `aux` trailer is part of the frame.
pub const OPAQUE_LOCUS: &[usize] = &[1, 2, 3, 4, 8, 10, 11, 12];
/// Exchange values without a codec. Slot zero is the Locus record.
pub const OPAQUE_EXCHANGE: &[usize] = &[1, 2, 8, 9, 10, 31, 32, 39, 41, 53, 56, 57];

fn opaque(field: Field) -> bool {
    match field {
        Field::Locus { index, .. } => OPAQUE_LOCUS.contains(&index),
        Field::Exchange { slot, .. } => OPAQUE_EXCHANGE.contains(&slot),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Frame(StateFileError),
    /// A field the writer always emits was absent, even if a reader can default it.
    Missing(Field),
    /// Invalid known child. The field name is scoped to Locus or Exchange.
    Locus(&'static str, GuardError),
    Exchange(&'static str, GuardError),
    ExchangeMisc(exchange_misc::ExchangeMiscDecodeError),
    /// The record keys, counts, order, aux value or end of input differed.
    NonCanonicalFrame,
    /// The reader can recover the value but the writer would change its bytes.
    NonCanonical(Field),
    /// A caller-modified value is outside the supported writer domain.
    InvalidValue(Field),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(e) => e.fmt(f),
            Self::Missing(field) => write!(f, "missing named value {field:?}"),
            Self::Locus(key, e) => write!(f, "exchange.locus.{key}: {e}"),
            Self::Exchange(key, e) => write!(f, "exchange.{key}: {e}"),
            Self::ExchangeMisc(e) => write!(f, "exchange.msc: {e}"),
            Self::NonCanonicalFrame => f.write_str("not a canonical named checkpoint frame"),
            Self::NonCanonical(field) => write!(f, "noncanonical named value {field:?}"),
            Self::InvalidValue(field) => write!(f, "invalid writer input {field:?}"),
        }
    }
}

impl std::error::Error for Error {}

/// The typed projection. Each group uses the index order of its existing
/// reader. All outer options are populated on success. An inner `None`
/// represents an explicit nil value.
#[derive(Clone, Debug, PartialEq)]
pub struct NamedCheckpoint<'a> {
    pub locus: Locus,
    pub scalars: [Option<Scalar>; 12],
    pub times: [Option<DateTime>; 3],
    pub guards: Guards,
    pub auctions: [Option<Option<GasAuction>>; 3],
    pub records: Records,
    pub maps: UserMaps,
    pub trackers: Trackers,
    pub agent_tracker: exchange::AgentTracker,
    pub sub_account_tracker: exchange::SubAccountTracker,
    pub spot_twap_tracker: exchange::SpotTwapTracker,
    pub validator_l1_stream_tracker: exchange::ValidatorL1StreamTracker,
    pub msc: exchange_misc::ExchangeMisc,
    opaque: Vec<(Field, &'a [u8])>,
}

fn exchange_error((key, e): (&'static str, impl Into<GuardError>)) -> Error {
    Error::Exchange(key, e.into())
}

fn value<'a>(state: &StateFile<'a>, field: Field) -> Result<&'a [u8], Error> {
    match field {
        Field::Locus { index, .. } => state.locus.fields[index],
        Field::Exchange { slot, .. } => state.exchange.fields[slot],
    }
    .ok_or(Error::Missing(field))
}

/// Decode a complete named frame. The stricter admission checks are local to
/// this API. They do not change #115's more permissive per-value reader rules.
pub fn decode_named_checkpoint(bytes: &[u8]) -> Result<NamedCheckpoint<'_>, Error> {
    let state = read_state_file(bytes).map_err(Error::Frame)?;
    let mut checkpoint = NamedCheckpoint {
        locus: Locus::read(&state)?,
        scalars: read_scalars(&state).map_err(exchange_error)?,
        times: read_times(&state).map_err(exchange_error)?,
        guards: read_guards(&state).map_err(exchange_error)?,
        auctions: read_gas_auctions(&state).map_err(exchange_error)?,
        records: read_records(&state).map_err(exchange_error)?,
        maps: read_user_maps(&state).map_err(exchange_error)?,
        trackers: read_trackers(&state).map_err(exchange_error)?,
        agent_tracker: exchange::read(&state, 3)?,
        sub_account_tracker: exchange::read(&state, 6)?,
        spot_twap_tracker: exchange::read(&state, 18)?,
        validator_l1_stream_tracker: exchange::read(&state, 48)?,
        msc: exchange::read_misc(&state)?,
        opaque: Vec::new(),
    };

    // Compare the frame in pieces so large opaque subtrees are never copied
    // into a second checkpoint just to validate framing. The callback sees
    // the prefix through the next key, including both map headers and aux.
    let mut rest = bytes;
    let tail = encode_named_checkpoint(|field, scratch| {
        let raw = value(&state, field)?;
        rest = rest
            .strip_prefix(scratch.as_slice())
            .and_then(|r| r.strip_prefix(raw))
            .ok_or(Error::NonCanonicalFrame)?;
        scratch.clear();
        if opaque(field) {
            checkpoint.opaque.push((field, raw));
        } else {
            checkpoint.write(field, scratch)?;
            if scratch.as_slice() != raw {
                return Err(Error::NonCanonical(field));
            }
            scratch.clear();
        }
        Ok(())
    })?;
    if rest != tail {
        return Err(Error::NonCanonicalFrame);
    }
    Ok(checkpoint)
}

impl<'a> NamedCheckpoint<'a> {
    /// Uninterpreted children, in wire order. There are no slices for typed
    /// children or the envelope.
    pub fn opaque_fields(&self) -> &[(Field, &'a [u8])] {
        &self.opaque
    }

    /// Rebuild every known value and the complete named framing, preserving
    /// the original bytes of each opaque child. This does not establish that
    /// the opaque values can be restored by the node.
    pub fn encode_preserving_opaque(&self) -> Result<Vec<u8>, Error> {
        let mut children = self.opaque.iter();
        encode_named_checkpoint(|field, out| {
            if opaque(field) {
                let (_, raw) = children
                    .next()
                    .filter(|(next, _)| *next == field)
                    .ok_or(Error::Missing(field))?;
                out.extend_from_slice(raw);
                Ok(())
            } else {
                self.write(field, out)
            }
        })
    }

    fn write(&self, field: Field, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut writer = Writer(out);
        match field {
            Field::Locus { index, .. } => self.locus.write(index, &mut writer),
            Field::Exchange { slot, .. } => self.write_exchange(slot, &mut writer),
        }
        .map_err(|_| Error::InvalidValue(field))
    }

    fn write_exchange(&self, slot: usize, w: &mut Writer<'_>) -> wire::Result {
        if let Some(i) = EXCHANGE_SCALARS.iter().position(|f| f.index == slot) {
            let field = EXCHANGE_SCALARS[i];
            return match (field.codec, self.scalars[i].ok_or(())?) {
                (_, Scalar::None) if field.optional => w.nil(),
                (Codec::Number, Scalar::F64(bits)) => Float(bits).encode(w),
                (Codec::Duration, Scalar::F64(bits)) => Seconds(bits).encode(w),
                (Codec::Unsigned | Codec::Ntl, Scalar::U64(v)) => v.encode(w),
                (Codec::Bool, Scalar::Bool(v)) => v.encode(w),
                _ => Err(()),
            };
        }
        if let Some(i) = EXCHANGE_TIMES.iter().position(|&s| s == slot) {
            return self.times[i].ok_or(())?.encode(w);
        }
        if let Some(i) = EXCHANGE_BUCKET_GUARDS.iter().position(|&s| s == slot) {
            return self.guards.bucket[i].ok_or(())?.encode(w);
        }
        if let Some(i) = EXCHANGE_GAS_AUCTIONS.iter().position(|&s| s == slot) {
            return self.auctions[i].ok_or(())?.encode(w);
        }
        let (records, maps, trackers) = (&self.records, &self.maps, &self.trackers);
        match slot {
            3 => self.agent_tracker.encode(w),
            6 => self.sub_account_tracker.encode(w),
            7 => records.allowed_liquidators.as_ref().ok_or(())?.encode(w),
            EXCHANGE_ERR_DUR_GUARD => self.guards.err_dur.ok_or(())?.encode(w),
            18 => self.spot_twap_tracker.encode(w),
            19 => maps.user_to_display_name.as_ref().ok_or(())?.encode(w),
            21 => maps.user_to_scheduled_cancel.as_ref().ok_or(())?.encode(w),
            22 => trackers.hyperliquidity.as_ref().ok_or(())?.encode(w),
            27 => records.pvs.ok_or(())?.encode(w),
            34 => maps.user_to_evm_state.as_ref().ok_or(())?.encode(w),
            35 => w.record([(
                "user_to_multi_sig_signers",
                trackers.multi_sig_tracker.as_ref().ok_or(())?,
            )]),
            36 => trackers.reserve_accumulators.as_ref().ok_or(())?.encode(w),
            40 => w.record([(
                "user_to_staking_link2",
                maps.staking_link_tracker.as_ref().ok_or(())?,
            )]),
            42 => records.default_hip3_limits.ok_or(())?.encode(w),
            44 => records.disabled_precompiles.as_ref().ok_or(())?.encode(w),
            47 => records.initial_usdc_evm_system_balance.ok_or(())?.encode(w),
            48 => self.validator_l1_stream_tracker.encode(w),
            49 => maps
                .user_to_evm_to_l1_wei_remaining
                .as_ref()
                .ok_or(())?
                .encode(w),
            51 => records.hil.ok_or(())?.encode(w),
            52 => trackers.oh.as_ref().ok_or(())?.encode(w),
            54 => records.pmi.ok_or(())?.encode(w),
            58 => self.msc.encode(w),
            _ => Err(()),
        }
    }
}
