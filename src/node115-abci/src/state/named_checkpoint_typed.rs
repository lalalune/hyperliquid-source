//! Strict, owned decoding of canonical #115 named MessagePack checkpoints.
//!
//! Every Exchange and Locus child has a typed codec. The supported value
//! domain is narrower than the native readers. Reject variant, layout or
//! normalization differences instead of retaining unvalidated input slices.
//! See RE-009-node115-abci-named-checkpoint for the integrated replay.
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
pub mod accounts;
pub mod bridge;
pub mod clearing;
pub mod controls;
pub mod exchange;
#[path = "../../../node115-assets/src/exchange_misc.rs"]
pub mod exchange_misc;
pub mod fees;
pub mod hyper;
mod locus;
pub mod open_orders;
pub mod perp;
pub mod spot;
pub mod spot_clearing;
pub mod stake;
pub mod timers;
pub mod vote_trackers;
mod wire;
pub use locus::{Hcm, Locus, LocusMisc, Restriction};
use wire::{Encode, Writer};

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
pub struct NamedCheckpoint {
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
    pub perp_dexs: perp::PerpDexs,
    pub spot_books: spot::Books,
    pub bridge2: bridge::Bridge2,
    pub staking: stake::Staking,
    pub c_staking: stake::CStaking,
    pub hyper_evm: hyper::HyperEvm,
    pub vtg: vote_trackers::Vtg,
    pub validator_l1_vote_tracker: vote_trackers::ValidatorL1VoteTracker,
    pub lhvt: vote_trackers::HashSignatureTracker,
    pub advt: vote_trackers::HashSignatureTracker,
    pub action_delayer: timers::ActionDelayer,
    pub priority_tracker: timers::PriorityTracker,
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
pub fn decode_named_checkpoint(bytes: &[u8]) -> Result<NamedCheckpoint, Error> {
    let state = read_state_file(bytes).map_err(Error::Frame)?;
    let checkpoint = NamedCheckpoint {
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
        perp_dexs: exchange::read(&state, 1)?,
        spot_books: exchange::read(&state, 2)?,
        bridge2: exchange::read(&state, 8)?,
        staking: exchange::read(&state, 9)?,
        c_staking: exchange::read(&state, 10)?,
        hyper_evm: exchange::read(&state, 31)?,
        vtg: exchange::read(&state, 32)?,
        validator_l1_vote_tracker: exchange::read(&state, 39)?,
        lhvt: exchange::read(&state, 56)?,
        advt: exchange::read(&state, 57)?,
        action_delayer: exchange::read(&state, 41)?,
        priority_tracker: exchange::read(&state, 53)?,
    };

    // Compare the frame one child at a time. Scratch initially holds only
    // the next part of the frame, including the field key and any map header.
    let mut rest = bytes;
    let tail = encode_named_checkpoint(|field, scratch| {
        let raw = value(&state, field)?;
        rest = rest
            .strip_prefix(scratch.as_slice())
            .and_then(|r| r.strip_prefix(raw))
            .ok_or(Error::NonCanonicalFrame)?;
        scratch.clear();
        checkpoint.write(field, scratch)?;
        if scratch.as_slice() != raw {
            return Err(Error::NonCanonical(field));
        }
        scratch.clear();
        Ok(())
    })?;
    if rest != tail {
        return Err(Error::NonCanonicalFrame);
    }
    Ok(checkpoint)
}

impl NamedCheckpoint {
    /// Emit every child from its owned representation in #115 writer order.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_named_checkpoint(|field, out| self.write(field, out))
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
            1 => self.perp_dexs.encode(w),
            2 => self.spot_books.encode(w),
            8 => self.bridge2.encode(w),
            9 => self.staking.encode(w),
            10 => self.c_staking.encode(w),
            31 => self.hyper_evm.encode(w),
            32 => self.vtg.encode(w),
            39 => self.validator_l1_vote_tracker.encode(w),
            56 => self.lhvt.encode(w),
            57 => self.advt.encode(w),
            41 => self.action_delayer.encode(w),
            53 => self.priority_tracker.encode(w),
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
