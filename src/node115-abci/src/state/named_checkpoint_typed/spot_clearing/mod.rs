//! Owned values for Locus field 2, named MessagePack key "scl".
//!
//! The #115 field reader also accepts positional records, alternate amounts
//! and a range of defaults. This module targets the spellings emitted at
//! 0x5aefeb0. The enclosing checkpoint verifies them by re-encoding each
//! value. See RE-009-node115-abci-spot-clearing-checkpoint.
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use node115_checkpoint_clock_text::{render_checkpoint_clock, time_producer::DateTime};

use super::super::state_guards::{GuardError, read_nonzero};
use super::super::state_maps::{UserMap, Wei, epoch};
use super::super::state_records::{User, Value, refuse, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Token, Unexpected};
use super::super::state_times::parse_time;
use super::exchange::{Keys, SeqMap, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

// String discriminants, including the ordering of deployer action map keys.
macro_rules! text_enum {
    ($name:ident { $($variant:ident = $spelling:literal,)+ }) => {
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub enum $name {
            $($variant,)+
        }

        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                match text(c)? {
                    $($spelling => Ok(Self::$variant),)+
                    _ => Err(GuardError::UnknownVariant),
                }
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.text(match self {
                    $(Self::$variant => $spelling,)+
                })
            }
        }
    };
}

pub mod metadata;
pub mod outcomes;

named_record!(SpotClearinghouse {
    meta: metadata::SpotMeta = "meta",
    user_states: SeqMap<SpotUserState> = "user_states",
    daily_exchange_scaled_and_raw_vlms: BTreeMap<Day, ScaledAndRawVolume> = "daily_exchange_scaled_and_raw_vlms",
    token_to_genesis: BTreeMap<u64, TokenGenesis> = "token_to_genesis",
    token_to_max_supply: BTreeMap<u64, Wei> = "token_to_max_supply",
    token_fees_collected: BTreeMap<u64, Wei> = "token_fees_collected",
    native_token: Option<u64> = "native_token",
    spot_dusting_opted_out_users: BTreeSet<User> = "spot_dusting_opted_out_users",
    evm_transfer_escrows: UserMap<BTreeMap<u64, Wei>> = "evm_transfer_escrows",
    eec: EvmEscrowCounter = "eec",
    eebl: Option<EvmEscrowLimits> = "eebl",
    token_to_pending_evm_contract: BTreeMap<u64, EvmContract> = "token_to_pending_evm_contract",
    pmr: UserMap<BTreeSet<u64>> = "pmr",
    soh: outcomes::SettledOutcomeHistory = "soh",
});

named_record!(SpotUserState {
    balances: BTreeMap<u64, UserBalance> = "b" or BTreeMap::new(),
    daily: BTreeMap<Day, AddCrossVolume> = "D" or BTreeMap::new(),
    volume: ScaledAndRawVolume = "S" or ScaledAndRawVolume::default(),
});

named_record!(UserBalance {
    total: Wei = "t" or Wei(0),
    hold: Wei = "h" or Wei(0),
    entry: Wei = "e" or Wei(0),
});

// The two date maps can have identical positional input but emit different
// records. User.D uses a/c. The exchange daily rows and User.S use s/r.
named_record!(AddCrossVolume {
    add: u64 = "a" or 0,
    cross: u64 = "c" or 0,
});

named_record!(
    #[derive(Default)]
    ScaledAndRawVolume {
        scaled: u64 = "s" or 0,
        raw: u64 = "r" or 0,
    }
);

named_record!(TokenGenesis {
    user_balances: UserMap<Wei> = "user_balances",
    existing_token_balances: BTreeMap<u64, Wei> = "existing_token_balances",
    blacklist_users: BTreeSet<User> = "blacklist_users",
});

named_record!(EvmEscrowCounter {
    n: u64 = "n" or 0,
    time: DateTime = "t" or epoch(),
});

named_record!(EvmEscrowLimits {
    n: u64 = "n" or 0,
    m: Positive = "m",
});

named_record!(EvmContract {
    address: User = "address",
    evm_extra_wei_decimals: ExtraWeiDecimals = "evm_extra_wei_decimals",
});

/// The calendar day stored by #115, including its ordinal and calendar flags.
/// Signed ordering sorts dates before year zero ahead of positive years.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Day(i32);

impl Day {
    pub fn parse(date: &str) -> Option<Self> {
        // Restrict this adapter to canonical dates. The most distant
        // representable years have a sign and six digits.
        if !(10..=13).contains(&date.len()) {
            return None;
        }
        let midnight = parse_time(&format!("{date}T00:00:00")).ok()?;
        let day = Self(midnight.date.packed);
        let text = render_checkpoint_clock(day.0 as u32, 0, 0)?;
        (text.as_str().strip_suffix("T00:00:00")? == date).then_some(day)
    }

    pub fn packed(self) -> i32 {
        self.0
    }
}

impl Value for Day {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        Self::parse(text(c)?).ok_or_else(|| ScalarError::InvalidValue(Unexpected::Str).into())
    }
}

impl Encode for Day {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let date = render_checkpoint_clock(self.0 as u32, 0, 0).ok_or(())?;
        w.text(date.as_str().strip_suffix("T00:00:00").ok_or(())?)
    }
}

/// The native limit and each approximate quote price reject zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Positive(pub NonZeroU64);

impl Value for Positive {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        read_nonzero(c, byte).map(Self)
    }
}

impl Encode for Positive {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

/// Contract decimal adjustments can be negative. TokenSpec decimals cannot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtraWeiDecimals(pub i8);

impl Value for ExtraWeiDecimals {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let (marker, token) = c.token()?;
        match token {
            Token::Signed(v) => i8::try_from(v)
                .map(Self)
                .map_err(|_| ScalarError::InvalidValue(Unexpected::Signed(v)).into()),
            Token::Unsigned(v) => i8::try_from(v)
                .map(Self)
                .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(v)).into()),
            _ => refuse(c, marker, token),
        }
    }
}

impl Encode for ExtraWeiDecimals {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if self.0 < -32 {
            w.0.push(0xd0);
        }
        w.0.push(self.0 as u8);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
