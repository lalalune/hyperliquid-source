use crate::l1_map::L1Map;
use crate::sign::{Chain, Hash, action_hash, agent, signer};
use crate::{ARGUMENTS, Address, ForceIncreaseEpoch, Key, Snapshots, Status, Validator};
use chrono::{NaiveDateTime, TimeDelta};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::mem::MaybeUninit;

#[allow(improper_ctypes)]
unsafe extern "Rust" {
    /// 0x15ed960.
    safe fn duration_from_seconds(seconds: f64) -> std::time::Duration;
    /// 0x1560a40, the function form of `cached_arguments`.
    safe fn cached_arguments_call() -> &'static str;
    safe fn opaque(x: *const u8) -> usize;
}

#[inline]
fn cached_arguments() -> &'static str {
    &ARGUMENTS
}

/// The conversion stands inside the call: `time` is copied before the seconds are converted.
#[inline]
fn add_seconds(time: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    time.checked_add_signed(TimeDelta::nanoseconds(duration_from_seconds(seconds).as_nanos().min(i64::MAX as u128) as i64))
        .unwrap_or(NaiveDateTime::MAX)
}

/// Not inline: the node seems to have this check in another unit.
pub fn bounded<K: Ord, V>(rows: L1Map<K, V>) -> Result<L1Map<K, V>, Status> {
    let len = rows.len();
    match len.cmp(&10_000) {
        Ordering::Greater => Err(Status::TooManyRows(MaybeUninit::uninit(), len)),
        _ => Ok(rows),
    }
}

#[inline]
fn stale() -> Status {
    let _ = cached_arguments();
    Status::StaleEpoch
}

impl Snapshots {
    /// 0x36cab90. The body is a stand-in.
    #[inline(never)]
    fn maybe_snapshot(&mut self, chain: Chain, now: &NaiveDateTime, round: u64) -> bool {
        opaque((&raw const *self).cast()) as u64 == round + chain as u64 + opaque((&raw const *now).cast()) as u64
    }

    /// 0x36c7f70. The body is a stand-in.
    #[inline(never)]
    fn has_quorum(&self, epoch: u64, signers: &BTreeSet<Key>) -> bool {
        opaque((&raw const *self).cast()) as u64 == epoch + opaque((&raw const *signers).cast()) as u64
    }

    fn validators(&self, epoch: u64) -> Result<&L1Map<Key, Validator>, Status> {
        match self.by_epoch.get(&epoch) {
            Some(snapshot) => Ok(&snapshot.validators),
            None => Err(Status::NoSnapshot),
        }
    }

    #[inline]
    fn cold_user(&self, epoch: u64, key: Key) -> Result<Address, Status> {
        Ok(self.validators(epoch)?.get(&key).ok_or(Status::NoValidator)?.cold)
    }

    /// 0x36c93c0.
    pub fn force_increase_epoch(&mut self, chain: Chain, action: ForceIncreaseEpoch) -> Result<(), Status> {
        let active = self.active;
        let next_time = add_seconds(&self.live.time, self.period.get() as f64);
        if self.validators(active).is_err() {
            return if self.maybe_snapshot(chain, &next_time, self.next) { Ok(()) } else { Err(stale()) };
        }
        let action = action;
        let ForceIncreaseEpoch { signatures, epoch, nonce } = action;
        let signatures = bounded(signatures)?;
        if epoch < u64::MAX / 20 {
        } else {
            return Err(Status::EpochOutOfRange(epoch));
        }
        let mut signers = BTreeSet::new();
        if epoch < self.next {
            return Err(stale());
        }
        for (key, signature) in signatures {
            let hash = Hash::from(action_hash(epoch, nonce));
            let agent = agent(chain, hash);
            let signer = signer(&signature, &agent).map_err(Status::Recovery)?;
            match self.cold_user(active, key) {
                Ok(user) => {
                    if signer != user {
                        return Err(Status::SignerMismatch);
                    }
                }
                Err(status) => return Err(status),
            }
            signers.insert(key);
        }
        if !self.has_quorum(active, &signers) {
            return Err(Status::NoQuorum);
        }
        if !self.maybe_snapshot(chain, &next_time, epoch) {
            let _ = cached_arguments_call();
            return Err(Status::StaleEpoch);
        }
        self.active = epoch;
        Ok(())
    }
}
