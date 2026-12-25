//! Locus slot 1, the named MessagePack value of `cls`.
//!
//! A row is the 19-field map emitted by 0x5aec940. The strict checkpoint
//! reader compares the bytes after encoding, so aliases, positional forms
//! and explicit defaults accepted by #115 cannot silently change a file.
//! See RE-009-node115-abci-clearing-checkpoint for the two writer replays.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU8, NonZeroU32};

use node115_checkpoint_clock_text::{render_checkpoint_clock, time_producer::DateTime};

use super::super::state_guards::{BucketGuard, ErrDurGuard, GuardError};
use super::super::state_maps::{epoch, record};
use super::super::state_records::{Hip3Limits, User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Unexpected};
use super::super::state_times::{TimeError, parse_time};
use super::super::state_trackers::{DeterministicEma, Float, OraclePx, Px};
use super::super::state_vaults::Ntli;
use super::exchange::{Keys, SeqMap, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

/// The order of these variants is also the order for map keys.
macro_rules! text_enum {
    ($name:ident { $($variant:ident = $key:literal,)+ }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
        pub enum $name { $($variant,)+ }

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                match text(c)? {
                    $($key => Ok(Self::$variant),)+
                    _ => Err(GuardError::UnknownVariant),
                }
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.text(match self { $(Self::$variant => $key,)+ })
            }
        }
    };
}

/// A named enum with one payload. Its key selects the payload type.
fn variant<'a>(c: &mut Cursor<'a>, byte: Option<u8>) -> Result<&'a str, GuardError> {
    refuse_byte::<()>(byte)?;
    if Keys::start(c)?.left != 1 {
        return Err(GuardError::UnknownVariant);
    }
    text(c)
}

mod market;
mod oracle;
mod users;
pub use market::*;
pub use oracle::*;
pub use users::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Clearinghouses(pub Vec<Clearinghouse>);

impl Value for Clearinghouses {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Ok(Self(Vec::read(c, byte)?))
    }
}

impl Encode for Clearinghouses {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

named_record!(Clearinghouse {
    meta: PerpMeta = "meta",
    user_states: UserStates = "user_states",
    oracle: Oracle = "oracle",
    total_net_deposit: Signed = "total_net_deposit",
    total_non_bridge_deposit: u64 = "total_non_bridge_deposit",
    perform_auto_deleveraging: bool = "perform_auto_deleveraging",
    adl_shortfall_remaining: u64 = "adl_shortfall_remaining",
    bridge2_withdraw_fee: u64 = "bridge2_withdraw_fee",
    daily_exchange_scaled_and_raw_vlms: BTreeMap<Day, ScaledAndRaw> = "daily_exchange_scaled_and_raw_vlms",
    halted_assets: BTreeSet<u64> = "halted_assets",
    override_max_signed_distances_from_oracle: BTreeMap<u64, Float> = "override_max_signed_distances_from_oracle",
    max_withdraw_leverage: MaxLeverage = "max_withdraw_leverage",
    last_set_global_time: DateTime = "last_set_global_time",
    lnsgt: DateTime = "lnsgt",
    usdc_ntl_scale: Scale = "usdc_ntl_scale",
    isolated_external: BTreeMap<u64, Float> = "isolated_external",
    isolated_oracle: BTreeMap<u64, Float> = "isolated_oracle",
    moh: MainOrHip3 = "moh",
    znfn: u64 = "znfn",
});

/// The row stores only the binary64 value at +0x4e0. The named writer
/// supplies a second, constant Token(0) in the scale tuple.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scale(pub Float);

impl Value for Scale {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let (scale, token) = <(Float, u64)>::read(c, byte)?;
        if token != 0 {
            return Err(invalid_unsigned(token));
        }
        Ok(Self(scale))
    }
}

impl Encode for Scale {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        (self.0, 0_u64).encode(w)
    }
}

/// Signed deposit, position size or open interest. Positive values use
/// the unsigned markers, even above the positive range of a signed width.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Signed(pub i64);

impl Value for Signed {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Ntli::read(c, byte).map(|v| Self(v.0))
    }
}

impl Encode for Signed {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self.0 {
            n @ 0.. => return (n as u64).encode(w),
            n @ -32.. => w.0.push(n as u8),
            n @ -128.. => w.0.extend([0xd0, n as u8]),
            n @ -32768.. => {
                w.0.push(0xd1);
                w.0.extend((n as i16).to_be_bytes());
            }
            n @ -2147483648.. => {
                w.0.push(0xd2);
                w.0.extend((n as i32).to_be_bytes());
            }
            n => {
                w.0.push(0xd3);
                w.0.extend(n.to_be_bytes());
            }
        }
        Ok(())
    }
}

fn invalid_unsigned(v: u64) -> GuardError {
    ScalarError::InvalidValue(Unexpected::Unsigned(v)).into()
}

macro_rules! narrow {
    ($name:ident, $ty:ty, $read:expr, $write:expr) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
        pub struct $name(pub $ty);

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                let n = u64::read(c, byte)?;
                ($read)(n).map(Self).ok_or_else(|| invalid_unsigned(n))
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                u64::from(($write)(self.0)).encode(w)
            }
        }
    };
}

narrow!(
    MaxLeverage,
    NonZeroU8,
    |n| u8::try_from(n).ok().and_then(NonZeroU8::new),
    NonZeroU8::get
);
narrow!(
    TableId,
    NonZeroU32,
    |n| u32::try_from(n).ok().and_then(NonZeroU32::new),
    NonZeroU32::get
);
narrow!(
    RawLeverage,
    NonZeroU32,
    |n| u32::try_from(n).ok().and_then(NonZeroU32::new),
    NonZeroU32::get
);
narrow!(SizeDecimals, u8, |n| u8::try_from(n).ok(), |x| x);

/// Chrono's packed date, ordered as a signed word. The time component used
/// for validation and formatting is absent from the wire.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Day(i32);

impl Day {
    pub fn parse(date: &str) -> Result<Self, TimeError> {
        let midnight = parse_time(&format!("{date}T00:00:00")).map_err(TimeError::Parse)?;
        Ok(Self(midnight.date.packed))
    }

    pub fn packed(self) -> i32 {
        self.0
    }
}

impl Value for Day {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        Ok(Self::parse(text(c)?)?)
    }
}

impl Encode for Day {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let midnight = render_checkpoint_clock(self.0 as u32, 0, 0).ok_or(())?;
        w.text(midnight.as_str().split_once('T').ok_or(())?.0)
    }
}

named_record!(PerpMeta {
    universe: Vec<Asset> = "universe",
    pdi: u64 = "pdi",
    margin_tables: BTreeMap<TableId, MarginTable> = "marginTableIdToMarginTable",
    collateral_token: u64 = "collateralToken",
    collateral_token_name: String = "collateralTokenName",
});

named_record!(Asset {
    size_decimals: SizeDecimals = "szDecimals",
    name: String = "name",
    margin_table_id: TableId = "marginTableId",
    margin_mode: MarginMode = "marginMode",
});

text_enum!(MarginMode {
    Normal = "normal",
    NoCross = "noCross",
    StrictIsolated = "strictIsolated",
});

named_record!(MarginTable {
    description: String = "description",
    tiers: MarginTiers = "margin_tiers",
    collateral_token: u64 = "collateral_token",
});

named_record!(MarginTier {
    lower_bound: u64 = "lower_bound",
    max_leverage: MaxLeverage = "max_leverage",
    maintenance_deduction: u64 = "maintenance_deduction",
});

/// #115 sorts tiers by lower bound and retains the last row on collision.
/// The canonical slice admits only strictly increasing bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarginTiers(pub Vec<MarginTier>);

impl MarginTiers {
    fn ordered(&self) -> bool {
        self.0
            .windows(2)
            .all(|w| w[0].lower_bound < w[1].lower_bound)
    }
}

impl Value for MarginTiers {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let tiers = Self(Vec::read(c, byte)?);
        if !tiers.ordered() {
            return Err(GuardError::UnknownVariant);
        }
        Ok(tiers)
    }
}

impl Encode for MarginTiers {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if !self.ordered() {
            return Err(());
        }
        self.0.encode(w)
    }
}

#[cfg(test)]
mod tests;
