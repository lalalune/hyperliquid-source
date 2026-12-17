//! Decoded tracker admission at 0x2c766e0. This caller has no pending
//! container and uses ordinary time bounds.
use super::Address;
use node115_nonce_key_decode::sequence::pending::Words;
use node115_nonce_key_decode::{sequence::pending::main_map::Tracker, tuple::Record};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub attempts: u64,
    pub accepted: u64,
}

/// Defined error fields only. A duplicate carries no bound.
#[derive(Debug, PartialEq, Eq)]
pub struct Rejection {
    pub tag: u16,
    pub nonce: u64,
    pub bound: Option<u64>,
}

impl Counters {
    /// Use a decoded (strictly ascending) tracker. Pass the #115 expanded
    /// window addresses from l1_shared::nonce_set. The window address in RDX
    /// can differ from the ring key in RCX.
    pub fn admit(
        &mut self,
        tracker: &mut Tracker,
        ring_key: Address,
        window_address: Address,
        nonce: u64,
        now: Words,
        expanded: &[Address; 19],
    ) -> Result<(), Rejection> {
        self.attempts = self.attempts.saturating_add(1);
        let rows = &mut tracker.agents.linked.state.nonces;
        let i = rows
            .iter()
            .position(|r| r.key == ring_key)
            .unwrap_or_else(|| {
                rows.push(Record {
                    key: ring_key,
                    values: alloc::vec::Vec::new(),
                });
                rows.len() - 1
            });
        let ring = &mut rows[i].values;
        let limit = if expanded.contains(&window_address) {
            400
        } else {
            100
        };
        let reject = |tag, bound| Rejection { tag, nonce, bound };
        if let Some(index) = ring.len().checked_sub(limit)
            && nonce < ring[index]
        {
            return Err(reject(0xcb, Some(ring[index])));
        }
        let clock = timestamp_ms(now);
        let upper = clock + 86_400_000;
        let lower = clock.saturating_sub(172_800_000);
        if nonce > upper {
            return Err(reject(0xcc, Some(upper)));
        }
        if nonce < lower {
            return Err(reject(0xcb, Some(lower)));
        }
        let Err(at) = ring.binary_search(&nonce) else {
            return Err(reject(0xcd, None));
        };
        ring.insert(at, nonce);
        ring.drain(..ring.len().saturating_sub(limit));
        self.accepted = self.accepted.saturating_add(1);
        Ok(())
    }
}

fn timestamp_ms(now: Words) -> u64 {
    let (packed, seconds, nanos) = now;
    let year = i64::from(packed.get() >> 13) - 1;
    let ordinal = i64::from((packed.get() >> 4) & 511);
    let day =
        year * 365 + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + ordinal;
    let ms =
        (day - 719_163) * 86_400_000 + i64::from(seconds) * 1000 + i64::from(nanos / 1_000_000);

    ms.max(0) as u64
}

/// Final tracker pass at 0x3be8463. Use the exchange clock at +0x60,
/// independently of the deadline clock passed in RCX.
pub fn prune_nonces(tracker: &mut Tracker, exchange_clock: Words) {
    let floor = timestamp_ms(exchange_clock).saturating_sub(172_800_000);
    tracker.agents.linked.state.nonces.retain_mut(|row| {
        let stale = row.values.iter().take_while(|&&n| n < floor).count();
        row.values.drain(..stale);
        !row.values.is_empty()
    });
}
