//! State hashes that wait for a quorum.
use base::{add_seconds, l1_map::L1Map};
use chrono::NaiveDateTime;
use l1::{Address, Key, Quorum, Ready, Registry};
use std::hint::black_box;
use std::marker::PhantomData;

/// Votes per height.
pub struct History<H>([u64; 9], PhantomData<H>);

impl<H> History<H> {
    /// 0x28ae690 and 0x28ae260
    #[inline(never)]
    fn quorum(&mut self, height: u64) -> Option<Quorum<Key, H>> {
        black_box((&mut self.0, height, std::any::type_name::<H>()));
        black_box(None)
    }
}

#[repr(C)]
pub struct Tracker<H> {
    history: History<H>,
    ready: Vec<Ready<H>>,
    pending: L1Map<u64, NaiveDateTime>,
    maximum: u64,
    delay: f64,
}

impl<H> Tracker<H> {
    /// Moves the heights whose delay is over to the ready rows and drops old heights above the budget.
    #[inline(never)]
    pub fn drain(&mut self, now: &NaiveDateTime, registry: &Registry) -> Vec<Ready<H>> {
        let budget = self.pending.len().saturating_sub(1000);
        let mut count = 0;
        self.pending.retain(|height, added| {
            if *now >= add_seconds(added, self.delay) {
                let Some(quorum) = self.history.quorum(*height) else { return false };
                let Quorum { hash, signers, weights } = quorum;
                crate::args::touch();
                let epoch = registry.epoch;
                let signers = signers
                    .into_iter()
                    .filter_map(|(key, vote)| registry.address(key, epoch).ok().map(|address| (address, vote)))
                    .collect();
                self.ready.push((*height, Quorum { hash, signers, weights }));
                return false;
            }
            if *now >= add_seconds(added, 60.0) && count < budget {
                count += 1;
                return false;
            }
            true
        });
        std::mem::take(&mut self.ready)
    }
}

/// A second user of the glue of one quorum type: the glue of its ready row is then a call at row + 8.
#[inline(never)]
pub fn drop_quorum<H>(quorum: &mut Option<Quorum<Address, H>>) {
    if let Some(quorum) = quorum.take() {
        drop(quorum);
    }
}
