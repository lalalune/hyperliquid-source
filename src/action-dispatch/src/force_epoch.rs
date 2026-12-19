//! ForceIncreaseEpoch (central arm 9). The active snapshot authenticates
//! the request. The newly published snapshot copies the current members.
use crate::{
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD,
    digest_vote::recover_signer,
    selection::{load, ActionView, DispatchError},
};
use action_wire::{keccak256, rmp_signable::exchange_agent_digest, Address};
use node115_staking::{
    snapshot_publication::{Moment, Store},
    weight_comparison::exceeds_threshold,
    EpochSnapshot, SnapshotStore, ValidatorEntry,
};
use std::{borrow::Cow, collections::BTreeSet};

/// The ordinary voting address is in Member::signer. The forced-epoch
/// comparison uses the other 20 bytes at row +0x54 (tree value +0x34).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Validator {
    pub epoch_signer: Address,
    pub stake: u64,
}

pub type Epochs = Store<Validator>;

/// 0x44e6980 constructs ABI tokens 6, 4, 4. The Agent on this path has
/// chain ID 1337 and a one-byte source chosen by the exchange mode.
pub fn digest(mode: u8, epoch: u64, nonce: u64) -> [u8; 32] {
    let mut abi = [0; 160];
    abi[31] = 96;
    abi[56..64].copy_from_slice(&epoch.to_be_bytes());
    abi[88..96].copy_from_slice(&nonce.to_be_bytes());
    abi[127] = 18;
    abi[128..146].copy_from_slice(b"forceIncreaseEpoch");
    let source = if mode == 3 { "a" } else { "b" };
    exchange_agent_digest(source, keccak256(&abi), 1337)
}

/// The publication store, when present, is authoritative for subsequent
/// withdrawal and digest votes. Those callers only query its selected epoch.
pub(crate) fn selected<'a>(
    epochs: Option<&Epochs>,
    fallback: &'a SnapshotStore,
) -> Cow<'a, SnapshotStore> {
    let Some(store) = epochs else {
        return Cow::Borrowed(fallback);
    };
    let epoch = store.selected_epoch;
    let mut snapshots = SnapshotStore::new(epoch);
    if let Some(snapshot) = store.history.get(&epoch) {
        let entries = snapshot
            .members
            .iter()
            .map(|(&key, value)| ValidatorEntry {
                key,
                signer: value.signer,
                hot_address: value.other.epoch_signer,
                stake: value.other.stake,
            })
            .collect();
        snapshots.insert_snapshot(EpochSnapshot { epoch, entries });
    }
    Cow::Owned(snapshots)
}

// 0x36c9417..0x36c9527. One positive whole-second period, capped at
// i64::MAX nanoseconds. All uncapped inputs are exact in f64.
fn following_moment<T>(store: &Store<T>) -> Moment {
    const MAX: Moment = Moment {
        packed_date: 0x7fff_d6de,
        seconds: 86_399,
        nanos: 999_999_999,
    };
    let old = store.moment;
    let delta = store
        .period
        .get()
        .saturating_mul(1_000_000_000)
        .min(i64::MAX as u64);
    let nanos = u64::from(old.nanos % 1_000_000_000) + delta;
    let seconds = u64::from(old.seconds) + nanos / 1_000_000_000;
    let year = (old.packed_date >> 13) - 1;
    let ordinal = (old.packed_date >> 4) & 511;
    let day = year * 365 + year.div_euclid(4) - year.div_euclid(100)
        + year.div_euclid(400)
        + ordinal
        + (seconds / 86_400) as i32;
    let packed_date = node115_daycount_date::node115_date_from_ce_days(day) as i32;
    if packed_date == 0 {
        return MAX;
    }
    Moment {
        packed_date,
        seconds: (seconds % 86_400) as u32,
        nanos: (nanos % 1_000_000_000) as u32,
    }
}

/// What the authentication of `0x36c93c0` reads of a member value: the
/// address its signature must recover to (tree value +0x34), and the weight
/// that `0x36c7f70` folds. In #115 the weight rows come from `0x3bcb550`,
/// which calls the stake rows `0x3dd9480` (`0x3bcb590`), and those sum each
/// value's delegations with `0x4351de0`.
pub trait Signatory {
    fn epoch_signer(&self) -> Address;
    fn stake(&self) -> u64;
}

impl Signatory for Validator {
    fn epoch_signer(&self) -> Address {
        self.epoch_signer
    }
    fn stake(&self) -> u64 {
        self.stake
    }
}

/// One `validatorsAndSignatures` row: the validator key and its 65-byte
/// signature, as at +0 and +32 of a 104-byte native row.
pub type SignedKey = ([u8; 32], [u8; 65]);

/// 0x2399040 forwards a cloned map and the two request words. Both map
/// layouts are projected as logical rows in native iteration order.
pub(crate) fn apply(
    store: &mut Epochs,
    action: &ActionView<'_>,
    mode: u8,
) -> Result<u64, DispatchError> {
    let count = load(action.bytes, 0x20, 8)?;
    let epoch = load(action.bytes, 0x28, 8)?;
    let nonce = load(action.bytes, 0x30, 8)?;
    let rows = (Some(action.rows.len()) == (count as usize).checked_mul(104)).then(|| {
        action
            .rows
            .chunks_exact(104)
            .map(|row| (row[..32].try_into().unwrap(), row[32..97].try_into().unwrap()))
            .collect::<Vec<SignedKey>>()
    });
    force_increase_epoch(store, count, epoch, nonce, rows.as_deref(), mode)
}

/// `0x36c93c0` on decoded rows. `rows` is `None` when the native rows do not
/// hold `count` entries, which is checked after the epoch. On success the
/// result is the newest key of the history, which `0x239912c` passes on to
/// `0x3688f90`.
pub fn force_increase_epoch<V: Clone + Signatory>(
    store: &mut Store<V>,
    count: u64,
    epoch: u64,
    nonce: u64,
    rows: Option<&[SignedKey]>,
    mode: u8,
) -> Result<u64, DispatchError> {
    use DispatchError::{InvalidRows, Overflow, Rejected};
    let next = following_moment(store);
    let Some(active) = store.history.get(&store.selected_epoch) else {
        // 0x36c9612 discards 0x9b. This branch uses +0x60, not the
        // supplied epoch, and does not perform the final +0x58 write.
        if !store.publish(mode, next, store.next_epoch) {
            return Err(Rejected(0x9c));
        }
        return Ok(*store.history.last_key_value().unwrap().0);
    };

    if count > 10_000 {
        return Err(Rejected(0x158));
    }
    if epoch >= TIMED_ROUTER_MAX_CWITHDRAW_WORD {
        return Err(Overflow(epoch));
    }
    if epoch < store.next_epoch {
        return Err(Rejected(0x9c));
    }
    let rows = rows.filter(|rows| rows.len() as u64 == count).ok_or(InvalidRows)?;
    let message = digest(mode, epoch, nonce);
    let mut voters = BTreeSet::new();
    for (key, signature) in rows {
        // 0x36c9eb2 recovers first. The key lookup and address check
        // precede deduplication, even for a repeated key.
        let signer = recover_signer(signature, &message)?;
        let validator = active.members.get(key).ok_or(Rejected(0x98))?;
        if validator.other.epoch_signer() != signer {
            return Err(Rejected(0x12e));
        }
        voters.insert(*key);
    }
    let weights = active
        .members
        .iter()
        .map(|(&k, v)| (k, v.other.stake()))
        .collect();
    if !exceeds_threshold(&weights, voters) {
        return Err(Rejected(0x9d));
    }
    if !store.publish(mode, next, epoch) {
        return Err(Rejected(0x9c));
    }
    store.selected_epoch = epoch;
    Ok(*store.history.last_key_value().unwrap().0)
}
