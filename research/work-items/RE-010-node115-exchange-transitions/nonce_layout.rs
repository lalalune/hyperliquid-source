//! RE-010. ABI evidence probe for both #115 owner layouts.
//! Reuse the RE-007 call signatures only. The two external bodies are
//! placeholders and this probe is compiled to an object, never executed.
#![forbid(unsafe_code)]

use stubs::{dispatch_exchange_entry, lookup_exchange_entry, L1Err, Time12};

#[repr(C)]
pub struct Owner<const GAP: usize> {
    header: [u8; 0x60],
    time: Time12,
    before_counts: [u8; GAP],
    attempts: u64,
    successes: u64,
    before_map: [u8; 0x3af0 - 0xb50],
    map_head: u64,
}

impl<const GAP: usize> Owner<GAP> {
    #[inline(never)]
    pub fn admit(&mut self, selector: u64, key: u64, nonce: u64) -> Result<(), L1Err> {
        self.attempts = self.attempts.saturating_add(1);
        let entry = lookup_exchange_entry(&mut self.map_head, key);
        dispatch_exchange_entry(entry, self.time, selector, nonce, false)?;
        self.successes = self.successes.saturating_add(1);
        Ok(())
    }
}

pub type Compact = Owner<{ 0xb40 - 0x6c }>;
pub type Extended = Owner<{ 0x16b0 - 0x6c }>;

fn main() {
    std::hint::black_box(Compact::admit as fn(&mut Compact, u64, u64, u64) -> Result<(), L1Err>);
    std::hint::black_box(Extended::admit as fn(&mut Extended, u64, u64, u64) -> Result<(), L1Err>);
}
