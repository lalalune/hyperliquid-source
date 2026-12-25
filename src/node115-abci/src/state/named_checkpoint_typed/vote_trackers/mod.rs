//! The four vote fields of the #115 named Exchange checkpoint. The global,
//! validator and height trackers share field names but have different key,
//! policy and voter types. See RE-009-node115-abci-vote-checkpoint.
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU8, NonZeroU32, NonZeroU64};

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_guards::{BucketGuard, GuardError};
use super::super::state_maps::{UserMap, Wei};
use super::super::state_records::{User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Unexpected};
use super::super::state_trackers::{Float, Seconds};
use super::exchange::{Keys, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

pub mod actions;
pub mod signatures;
pub use actions::{GlobalAction, ValidatorAction};
pub use signatures::{Digest, HashSignatureTracker};

fn marker(c: &mut Cursor<'_>, expected: u8) -> Result<(), GuardError> {
    let m = c.take(1)?[0];
    if m != expected {
        return Err(ScalarError::Marker(m).into());
    }
    Ok(())
}

// Keep the two zero-width representations separate. A key of type Nil is
// still an actual key: at most one such row is possible in a map.
macro_rules! singleton {
    ($name:ident, $marker:literal) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name;

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                marker(c, $marker)?;
                Ok(Self)
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.0.push($marker);
                Ok(())
            }
        }
    };
}

singleton!(Nil, 0xc0);
singleton!(EmptyPolicy, 0x90);

/// An unresolved quorum is the bare string "N". A resolved quorum is a
/// one-key map, including when that key's payload is nil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Quorum<T> {
    Unresolved,
    Resolved(T),
}

impl<T: Value> Value for Quorum<T> {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            c.at += 1;
            if text(c)? == "Q" {
                return Ok(Self::Resolved(T::read(c, None)?));
            }
        } else if text(c)? == "N" {
            return Ok(Self::Unresolved);
        }
        Err(GuardError::UnknownVariant)
    }
}

impl<T: Encode> Encode for Quorum<T> {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Unresolved => w.text("N"),
            Self::Resolved(v) => w.record([("Q", v)]),
        }
    }
}

named_record!(Policy {
    q: Float = "q",
    i: Float = "i",
});

named_record!(Vtg {
    name: String = "name",
    hsc: EmptyPolicy = "hsc",
    i: BTreeMap<Nil, GlobalState> = "i",
});

named_record!(GlobalState {
    qst: Quorum<GlobalAction> = "qst",
    vts: BTreeMap<GlobalAction, GlobalVotes> = "vts",
});

named_record!(GlobalVotes {
    vks: BTreeMap<Digest, Nil> = "vks",
    hvs: UserMap<Nil> = "hvs",
});

named_record!(ValidatorL1VoteTracker {
    prune_bucket_guard: BucketGuard = "prune_bucket_guard",
    at2: BTreeMap<ValidatorAction, ActionTracker> = "at2",
    active: bool = "active",
    hc: Policy = "hc",
});

named_record!(ActionTracker {
    eti: DateTime = "eti",
    vtr: ValidatorVotes = "vtr",
    qre: bool = "qre",
    sta: Stakes = "sta",
});

named_record!(ValidatorVotes {
    name: String = "name",
    hsc: Policy = "hsc",
    i: BTreeMap<Nil, ValidatorState> = "i",
});

named_record!(ValidatorState {
    qst: Quorum<Nil> = "qst",
    vts: BTreeMap<Nil, Voters> = "vts",
});

named_record!(Voters {
    vks: UserMap<Nil> = "vks",
    hvs: UserMap<Nil> = "hvs",
});

named_record!(Stakes {
    vas: UserMap<Wei> = "vas",
    qsf: Float = "qsf",
});

// These wrappers let the type express width and nonzero restrictions while
// reusing the common shortest unsigned integer writer.
macro_rules! number {
    ($name:ident, $repr:ty, $inner:ty) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
        pub struct $name(pub $inner);

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                let x = u64::read(c, byte)?;
                let invalid = |_| ScalarError::InvalidValue(Unexpected::Unsigned(x));
                let narrowed = <$repr>::try_from(x).map_err(invalid)?;
                let value = <$inner>::try_from(narrowed)
                    .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(x)))?;
                Ok(Self(value))
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                u64::from(<$repr>::from(self.0)).encode(w)
            }
        }
    };
}

number!(Byte, u8, u8);
number!(Word, u32, u32);
number!(PositiveByte, u8, NonZeroU8);
number!(PositiveWord, u32, NonZeroU32);
number!(Positive, u64, NonZeroU64);

#[cfg(test)]
mod tests;
