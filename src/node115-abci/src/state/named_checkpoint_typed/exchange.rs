//! Additional Exchange values in the named writer format. These records
//! describe the emitted spelling only. The binary readers also accept some
//! positional arrays, aliases and defaults that named mode will reject.
use std::collections::{BTreeMap, BTreeSet};

use node115_checkpoint_clock_text::{render_checkpoint_clock, time_producer::DateTime};

use super::super::state_file::{EXCHANGE_FIELDS, StateFile};
use super::super::state_guards::{BucketGuard, GuardError};
use super::super::state_maps::UserMap;
use super::super::state_records::{User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError};
use super::super::state_trackers::{Float, Px, Seconds, Spot, Sz, UsdcNtl};
use super::exchange_misc as misc;
use super::locus::text;
use super::wire::{self, Encode, Writer};
use super::{Error, Field, value};

pub(super) fn read<T: Value>(state: &StateFile<'_>, slot: usize) -> Result<T, Error> {
    let key = EXCHANGE_FIELDS[slot];
    let bytes = value(state, Field::Exchange { slot, key })?;
    let mut c = Cursor { bytes, at: 0 };
    let result = T::read(&mut c, None).map_err(|e| Error::Exchange(key, e))?;
    if c.at != bytes.len() {
        return Err(Error::Exchange(key, GuardError::Desync(bytes.len() - c.at)));
    }
    Ok(result)
}

pub(super) fn read_misc(state: &StateFile<'_>) -> Result<misc::ExchangeMisc, Error> {
    let key = EXCHANGE_FIELDS[58];
    let bytes = value(state, Field::Exchange { slot: 58, key })?;
    let (msc, left) =
        misc::decode_exchange_misc_with_depth(bytes, 32).map_err(Error::ExchangeMisc)?;
    if left != 0 {
        return Err(Error::Exchange(key, GuardError::Desync(left)));
    }
    Ok(msc)
}

// Track the declared count so an omitted last member cannot consume a
// sibling's key. Named records use fixmap or the shortest map16 header.
pub(super) struct Keys<'a> {
    next: Option<&'a str>,
    pub(super) left: u16,
}

impl<'a> Keys<'a> {
    pub(super) fn start(c: &mut Cursor<'a>) -> Result<Self, GuardError> {
        let m = c.take(1)?[0];
        let left = match m {
            0x80..=0x8f => u16::from(m & 15),
            0xde => {
                let n = c.be(2)? as u16;
                if n < 16 {
                    return Err(ScalarError::Marker(m).into());
                }
                n
            }
            _ => return Err(ScalarError::Marker(m).into()),
        };
        Ok(Self { next: None, left })
    }

    pub(super) fn take<T: Value>(
        &mut self,
        c: &mut Cursor<'a>,
        name: &'static str,
    ) -> Result<Option<T>, GuardError> {
        if self.left == 0 {
            return Ok(None);
        }
        if self.next.is_none() {
            self.next = Some(text(c)?);
        }
        if self.next != Some(name) {
            return Ok(None);
        }
        self.next = None;
        self.left -= 1;
        T::read(c, None).map(Some)
    }
}

/// A member with `or` is suppressed when equal to its default. The final
/// byte comparison also rejects spelling that explicitly includes a default.
macro_rules! named_record {
    ($(#[$attr:meta])* $name:ident $(<$asset:ident = $base:ty>)? { $($member:ident : $ty:ty = $key:literal $(or $default:expr)?,)+ }) => {
        $(#[$attr])*
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub struct $name $(<$asset = $base>)? {
            $(pub $member: $ty,)+
        }

        impl $(<$asset: Value>)? Value for $name $(<$asset>)? {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                let mut keys = Keys::start(c)?;
                let result = Self {
                    $($member: named_record!(@read keys.take(c, $key)?, $key $(, $default)?),)+
                };
                if keys.left != 0 {
                    return Err(GuardError::UnknownVariant);
                }
                Ok(result)
            }
        }

        impl $(<$asset: Encode>)? Encode for $name $(<$asset>)? {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.sparse([$(($key, named_record!(@write self.$member $(, $default)?)),)+])
            }
        }
    };
    (@read $v:expr, $key:literal) => { $v.ok_or(GuardError::MissingField($key))? };
    (@read $v:expr, $key:literal, $default:expr) => { $v.unwrap_or_else(|| $default) };
    (@write $v:expr) => { Some(&$v as &dyn Encode) };
    (@write $v:expr, $default:expr) => { ($v != $default).then_some(&$v as &dyn Encode) };
}
pub(super) use named_record;

/// An insertion-ordered map, usually keyed by address. This is a different wire contract
/// from the sorted user maps in most of Exchange.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeqMap<T, K = User>(pub Vec<(K, T)>);

impl<T, K: Ord> SeqMap<T, K> {
    fn unique(&self) -> bool {
        let mut seen = BTreeSet::new();
        self.0.iter().all(|(k, _)| seen.insert(k))
    }
}

impl<T: Value, K: Ord + Value> Value for SeqMap<T, K> {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let map = Self(Vec::read(c, byte)?);
        if !map.unique() {
            return Err(GuardError::DuplicateKey);
        }
        Ok(map)
    }
}

impl<T: Encode, K: Ord + Encode> Encode for SeqMap<T, K> {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if !self.unique() {
            return Err(());
        }
        self.0.encode(w)
    }
}

named_record!(SubAccount {
    name: String = "n",
    sub_account: User = "s",
    master: User = "m",
});

named_record!(SubAccountTracker {
    user_to_sub_accounts: SeqMap<Vec<SubAccount>> = "user_to_sub_accounts",
    sub_account_to_master: SeqMap<User> = "sub_account_to_master",
});

named_record!(MainAgent {
    valid_until: Option<DateTime> = "v" or None,
    address: User = "a",
});

named_record!(ExtraAgent {
    name: String = "n" or String::new(),
    valid_until: Option<DateTime> = "v" or None,
    address: User = "a",
});

fn clock_key(t: &DateTime) -> (i32, u32, u32) {
    (t.date.packed, t.seconds_of_day, t.nanoseconds)
}

/// The pending set orders pairs by address, then by time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRemovals(pub Vec<(User, DateTime)>);

impl Value for PendingRemovals {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Ok(Self(Vec::read(c, byte)?))
    }
}

impl Encode for PendingRemovals {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if !self
            .0
            .iter()
            .map(|(u, t)| (u, clock_key(t)))
            .is_sorted_by(|x, y| x < y)
        {
            return Err(());
        }
        self.0.encode(w)
    }
}

named_record!(AgentTracker {
    user_to_main_agent: SeqMap<MainAgent> = "user_to_main_agent",
    user_to_extra_agents: SeqMap<Vec<ExtraAgent>> = "user_to_extra_agents",
    agent_to_user: SeqMap<User> = "agent_to_user",
    address_to_nonce_set: SeqMap<BTreeSet<u64>> = "address_to_nonce_set",
    user_to_pending_agent_removals: SeqMap<PendingRemovals> = "user_to_pending_agent_removals",
});

named_record!(LatestValue {
    time: DateTime = "t",
    value: Float = "v",
});

named_record!(RiskFreeRate {
    values: UserMap<LatestValue> = "v",
    median: Option<Float> = "m",
    bucket: BucketGuard = "b",
});

named_record!(ValidatorL1StreamTracker {
    risk_free_rate: RiskFreeRate = "risk_free_rate",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    A,
    B,
}

impl Value for Side {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        match text(c)? {
            "A" => Ok(Self::A),
            "B" => Ok(Self::B),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for Side {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.text(match self {
            Self::A => "A",
            Self::B => "B",
        })
    }
}

named_record!(TwapHeapKey {
    next_slice_time: DateTime = "next_slice_time",
    user: User = "user",
    twap_id: u64 = "twap_id",
});

/// The writer traverses the heap array directly. The stored parent precedes
/// or equals each child. There is no total ordering between siblings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunningHeap(pub Vec<TwapHeapKey>);

impl Value for RunningHeap {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Ok(Self(Vec::read(c, byte)?))
    }
}

impl Encode for RunningHeap {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let key = |i: usize| {
            let row = &self.0[i];
            (clock_key(&row.next_slice_time), row.user, row.twap_id)
        };
        if (1..self.0.len()).any(|i| key((i - 1) / 2) > key(i)) {
            return Err(());
        }
        self.0.encode(w)
    }
}

named_record!(TwapSchedule<Asset = Spot> {
    r: bool = "r" or false,
    upper_r: bool = "R" or false,
    asset: Asset = "a",
    side: Side = "s",
    size: Sz = "z",
    duration: Seconds = "d",
    sp: Option<Px> = "sp",
});

named_record!(TwapTrigger {
    a: bool = "a" or false,
    price: Px = "p",
});

named_record!(TwapState<Asset = Spot> {
    user: User = "u",
    schedule: TwapSchedule<Asset> = "s",
    t: u64 = "t",
    next_slice_time: DateTime = "n",
    e: Sz = "e",
    upper_e: UsdcNtl = "E",
    upper_s: u64 = "S",
});

named_record!(WaitingTwap<Asset = Spot> {
    user: User = "u",
    trigger: TwapTrigger = "t",
    schedule: TwapSchedule<Asset> = "s",
    upper_t: u64 = "T",
});

named_record!(TwapTracker<Asset = Spot> {
    running_heap: RunningHeap = "running_heap",
    user_to_id_to_state: UserMap<BTreeMap<u64, TwapState<Asset>>> = "user_to_id_to_state",
    user_to_id_to_waiting: UserMap<BTreeMap<u64, WaitingTwap<Asset>>> = "user_to_id_to_waiting",
});

pub type SpotTwapTracker = TwapTracker<Spot>;

// The type alias in the ExchangeMisc reader uses the same text representation
// for address keys, set members and visor versions.
impl Encode for misc::Address {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        User(*self).encode(w)
    }
}

impl Encode for misc::AccountType {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.text(match self {
            Self::Technical => "technical",
            Self::Treasury => "treasury",
        })
    }
}

impl Encode for misc::OraclePx {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.raw().encode(w)
    }
}

impl Encode for misc::OracleUpdates {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let name = match self.source {
            misc::OracleSource::Oracle => "Oracle",
            misc::OracleSource::ReferenceOracle => "ReferenceOracle",
        };
        w.record([("u", &self.updates), ("l", &name)])
    }
}

impl Encode for misc::NaiveDateTime115 {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let text = render_checkpoint_clock(self.packed_date, self.secs, self.nanos).ok_or(())?;
        w.text(text.as_str())
    }
}

impl Encode for misc::PublisherVisorVersionReport {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.record([("version", &self.version), ("time", &self.time)])
    }
}

impl Encode for misc::ExchangeMisc {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let sgd = self.sgd.map(|duration| Seconds(duration.to_bits()));
        let sog = BucketGuard {
            last_bucket: self.sog.last_bucket,
            bucket_millis: self.sog.bucket_millis,
        };
        w.record([
            ("uta", &self.uta),
            ("mou", &self.mou),
            ("sgd", &sgd),
            ("sog", &sog),
            ("tde", &self.tde),
            ("tce", &self.tce),
            ("i", &self.i),
            ("mtpt", &self.mtpt),
            ("pmc", &self.pmc),
            ("sre", &self.sre),
            ("vpv", &self.vpv),
            ("aci", &self.aci),
        ])
    }
}
