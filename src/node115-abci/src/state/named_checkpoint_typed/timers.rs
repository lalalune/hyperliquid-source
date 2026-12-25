//! Named Exchange fields 41 and 53, observed at 0x5675fc0 and 0x5676590.
//! See RE-009-node115-abci-timers-checkpoint for the two visitor replays.
//! The action payload is a closed subset. Unsupported cases fail the field.

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_gas_auctions::GasAuction;
use super::super::state_guards::GuardError;
use super::super::state_maps::{UserMap, Wei, record};
use super::super::state_records::{User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Unexpected};
use super::super::state_trackers::{Float, Seconds, UsdcNtl};
use super::super::state_vaults::Ntli;
use super::exchange::{Keys, SeqMap, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

pub mod action;

fn marker(c: &mut Cursor<'_>, expected: u8) -> Result<(), GuardError> {
    let actual = c.take(1)?[0];
    if actual != expected {
        return Err(ScalarError::Marker(actual).into());
    }
    Ok(())
}

// The upstream gas auction already implements Guard and has a named writer.
// This adapter reads a required auction inside a priority row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Auction(pub GasAuction);

impl Value for Auction {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        record(c, byte).map(Self)
    }
}

impl Encode for Auction {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

fn octet(c: &mut Cursor<'_>) -> Result<u8, GuardError> {
    let n = u64::read(c, None)?;
    u8::try_from(n).map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(n)).into())
}

/// The named writer uses an externally tagged IPv4 address and four integers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeIp(pub [u8; 4]);

impl Value for NodeIp {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x81)?;
        if text(c)? != "Ip" {
            return Err(GuardError::UnknownVariant);
        }
        marker(c, 0x94)?;
        Ok(Self([octet(c)?, octet(c)?, octet(c)?, octet(c)?]))
    }
}

impl Encode for NodeIp {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.record([("Ip", &self.0.map(u64::from))])
    }
}

/// Signed amount stored by the paid-map reader. The unsigned marker range
/// stops at i64::MAX. Both negative fixints and longer signed forms occur.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedAmount(pub i64);

impl Value for SignedAmount {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Ntli::read(c, byte).map(|n| Self(n.0))
    }
}

impl Encode for SignedAmount {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self.0 {
            n @ 0.. => return (n as u64).encode(w),
            n @ -32.. => w.0.push(n as u8),
            n @ -128.. => w.0.extend_from_slice(&[0xd0, n as u8]),
            n @ -32768.. => {
                w.0.push(0xd1);
                w.0.extend_from_slice(&(n as i16).to_be_bytes());
            }
            n @ -2147483648.. => {
                w.0.push(0xd2);
                w.0.extend_from_slice(&(n as i32).to_be_bytes());
            }
            n => {
                w.0.push(0xd3);
                w.0.extend_from_slice(&n.to_be_bytes());
            }
        }
        Ok(())
    }
}

named_record!(GossipPriorityGasAuction {
    auction: Auction = "a",
    cw: Option<NodeIp> = "cw",
    pw: Option<NodeIp> = "pw",
});

named_record!(
    /// The gm field is wrapped in its own single-member record.
    GossipPriorityParams {
        gm: u64 = "gm",
    }
);

// 0x3094130 dispatches four distinct positions. The first two use the
// nonnegative Wei and Ntl readers, the final pair uses signed Ntli.
named_record!(PriorityGasPaid {
    w: Wei = "w" or Wei(0),
    u: UsdcNtl = "u" or UsdcNtl(0),
    upper_c: SignedAmount = "C" or SignedAmount(0),
    upper_p: SignedAmount = "P" or SignedAmount(0),
});

named_record!(PriorityRateDelayParams {
    d: Seconds = "d",
    upper_d: Seconds = "D",
    r: Float = "r",
    b: Option<Seconds> = "b",
    a: bool = "a",
    upper_a: Option<Seconds> = "A",
});

named_record!(
    /// Slot 53, wire key pt. The paid map is in insertion order. The first
    /// child distinguishes nil from a present, empty auction vector.
    PriorityTracker {
        gpa: Option<Vec<GossipPriorityGasAuction>> = "gpa",
        gpc: GossipPriorityParams = "gpc",
        pgp: SeqMap<PriorityGasPaid> = "pgp",
        prp: PriorityRateDelayParams = "prp",
        mdb: Wei = "mdb",
    }
);

/// 0x3bd36e0 distinguishes Evm and Broadcaster. The former is a bin8
/// payload of 32 bytes. The latter is a lowercase user address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Broadcaster {
    Evm([u8; 32]),
    Broadcaster(User),
}

impl Value for Broadcaster {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x81)?;
        match text(c)? {
            "Evm" => {
                marker(c, 0xc4)?;
                if c.take(1)?[0] != 32 {
                    return Err(GuardError::SliceLength);
                }
                Ok(Self::Evm(c.take(32)?.try_into().unwrap()))
            }
            "Broadcaster" => User::read(c, None).map(Self::Broadcaster),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for Broadcaster {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Evm(bytes) => {
                w.map(1)?;
                w.text("Evm")?;
                w.0.extend_from_slice(&[0xc4, 32]);
                w.0.extend_from_slice(bytes);
                Ok(())
            }
            Self::Broadcaster(user) => w.record([("Broadcaster", user)]),
        }
    }
}

named_record!(DelayedActionId {
    height: u64 = "height",
    tx_index: u64 = "tx_index",
});

named_record!(DelayedAction {
    user: User = "user",
    action: action::Action = "action",
    id: DelayedActionId = "id",
    is_frontend: bool = "is_frontend",
    expires_after: Option<u64> = "expires_after",
    broadcaster: Broadcaster = "broadcaster",
});

/// #115 sorts by timestamp across buckets and retains each bucket's own
/// vector order. Empty buckets count. Equal keys are a reader error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schedule(pub Vec<(DateTime, Vec<DelayedAction>)>);

impl Schedule {
    fn ordered(&self) -> bool {
        self.0
            .iter()
            .map(|(t, _)| (t.date.packed, t.seconds_of_day, t.nanoseconds))
            .is_sorted_by(|a, b| a < b)
    }
}

impl Value for Schedule {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let schedule = Self(Vec::read(c, byte)?);
        if !schedule.ordered() {
            return Err(GuardError::UnknownVariant);
        }
        Ok(schedule)
    }
}

impl Encode for Schedule {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if !self.ordered() {
            return Err(());
        }
        self.0.encode(w)
    }
}

named_record!(
    /// Slot 41. Counts are encoded independently of the three maps.
    ActionDelayer {
        delayed_actions: Schedule = "delayed_actions",
        user_to_n_delayed_actions: UserMap<u64> = "user_to_n_delayed_actions",
        ldb: UserMap<DateTime> = "ldb",
        n_total_delayed_actions: u64 = "n_total_delayed_actions",
        max_n_delayed_actions: u64 = "max_n_delayed_actions",
        delay_scale: Float = "delay_scale",
    }
);

#[cfg(test)]
mod tests;
