//! The post-eligibility portions of 0x54848e0 and 0x54851a0. The address
//! controlling the nonce window can differ from the owner of the ring.
//! The caller supplies both after the earlier account lookups.

use crate::{
    error_display::TAG_ACTION_ALREADY_EXPIRED,
    nonce_set::{self, NonceReject, NonceRing},
    variants::tag_to_index,
    ActionContext, Address,
};
use std::num::NonZeroU64;

/// The positive quantity returned by 0x36c5a80.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionWeight(NonZeroU64);

impl ActionWeight {
    pub const ONE: Self = Self(NonZeroU64::MIN);

    pub fn from_count(n: u64) -> Self {
        Self(NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN))
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }

    /// 0x3d38680. A MultiSig wrapper with an empty signature list still
    /// has the weight of the inner action.
    pub fn multi_sig(self, signatures: u64) -> Self {
        Self::from_count(self.get().saturating_mul(signatures.max(1)))
    }

    /// Read only the fields used by the weight dispatcher from a native
    /// Action record. For MultiSig pass the weight of the object referenced
    /// at +0x20. This function never dereferences a native pointer.
    pub fn from_record(record: &[u8], inner: Option<Self>) -> Option<Self> {
        let word = |offset| {
            Some(u64::from_le_bytes(
                record.get(offset..)?.get(..8)?.try_into().ok()?,
            ))
        };
        let index = tag_to_index(word(0)?)?;
        let n = match index {
            2 | 3 | 4 | 14 => word(0x18)?,
            24 => 1 + word(0x40)?.saturating_add(word(0x20)?) / 20,
            52 => return Some(inner?.multi_sig(word(0x18)?)),
            // Hip3Deploy at +8. The tag-17 arm of 0x37bdec0 selects a
            // second table using the high-bit niche in the next word.
            68 => match *record.get(8)? {
                0 | 1 | 3..=16 => 1,
                2 => 1 + word(0x28)? / 20,
                17 => match word(0x10)? {
                    0..=0x7fff_ffff_ffff_ffff => word(0x20)?,
                    0x8000_0000_0000_0000..=0x8000_0000_0000_0002 | 0x8000_0000_0000_0006 => 1,
                    0x8000_0000_0000_0003 => word(0x28)?,
                    0x8000_0000_0000_0004 => 20,
                    0x8000_0000_0000_0005 => word(0x20)?,
                    0x8000_0000_0000_0007 => 1 + word(0x30)? / 20,
                    _ => return None,
                },
                _ => return None,
            },
            _ => 1,
        };
        Some(Self::from_count(n))
    }
}

/// The three clock words copied from state +0x60, +0x64 and +0x68.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockClock {
    pub date: i32,
    pub seconds: u32,
    pub nanos: u32,
}

impl BlockClock {
    pub fn millis(self) -> u64 {
        nonce_set::clock_to_unix_millis(
            self.date >> 13,
            (self.date as u32 >> 4) & 511,
            self.seconds,
            self.nanos,
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayCounters {
    pub attempts: u64,
    pub admitted: u64,
}

/// Projection of the signer's usage row at +8 and +0x30. Word +8 is what
/// userRateLimit reports through 0x2b91990.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExpiryUsage {
    pub weight: u64,
    pub last_charge: Option<BlockClock>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    Nonce(NonceReject),
    Expired,
}

impl ReplayError {
    pub const fn tag(self) -> u16 {
        match self {
            Self::Nonce(e) => e.tag(),
            Self::Expired => TAG_ACTION_ALREADY_EXPIRED,
        }
    }
}

/// State selected for one eligible action. Counters are shared by the caller,
/// the ring is keyed by the address at +0x2b and usage by the signer at +3.
pub struct ReplayAdmission<'a> {
    pub counters: &'a mut ReplayCounters,
    pub ring: &'a mut NonceRing,
    pub signer: Address,
    pub usage: &'a mut ExpiryUsage,
}

impl ReplayAdmission<'_> {
    /// On expiry the nonce remains consumed. The equality boundary proceeds
    /// to ordinary dispatch. This stage does not execute that dispatch.
    ///
    /// The ordinary branch (0x5484e05, 0x54856c5) also charges the weight,
    /// once, and stamps the clock before the dispatch call (0x5484f4d,
    /// 0x548580d). See RE-012-i11361-action-usage-charge.
    pub fn admit(
        &mut self,
        context: &ActionContext,
        clock: BlockClock,
        weight: ActionWeight,
    ) -> Result<(), ReplayError> {
        self.counters.attempts = self.counters.attempts.saturating_add(1);
        let now = clock.millis();
        self.ring
            .admit(&self.signer, context.nonce, now, None)
            .map_err(ReplayError::Nonce)?;
        self.counters.admitted = self.counters.admitted.saturating_add(1);
        let expired = context.expires_after.is_some_and(|expiry| expiry < now);
        let charge = if expired {
            weight.get().saturating_mul(5)
        } else {
            weight.get()
        };
        self.usage.weight = self.usage.weight.saturating_add(charge);
        self.usage.last_charge = Some(clock);
        if expired {
            return Err(ReplayError::Expired);
        }
        Ok(())
    }
}
