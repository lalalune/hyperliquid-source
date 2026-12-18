// RE-004 #3913, Linux x86-64 node #115. Compile-only layout probe.
use rayon::prelude::*;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

type Key = [u8; 20];
type Change = [u64; 19];
type State = [u64; 8];

#[repr(C)]
pub struct Row {
    prefix: u64,
    state: State,
    key: Key,
}

// The four captures and the selector ABI come from 0x5b35b16..0x5b35b48.
// Opaque pointees and words model access widths, not the domain types.
extern "Rust" {
    fn tier_changes(
        context: &[u64; 1],
        user: (Key, &State),
        date: u32,
        rolling_total: u64,
        supply: (u64, u64),
    ) -> Vec<Change>;
}

pub fn collect_changes(
    rows: &[Row],
    context: &[u64; 1],
    date: u32,
    rolling_total: u64,
    supply: (u64, u64),
) -> Vec<(Key, Vec<Change>)> {
    let changed = |(key, state): (&Key, &State)| {
        // An unresolved Rust call in the object. This probe is never linked or run.
        let changes = unsafe { tier_changes(context, (*key, state), date, rolling_total, supply) };
        if changes.is_empty() {
            None
        } else {
            Some((*key, changes))
        }
    };
    rows.par_iter()
        .map(|row| (&row.key, &row.state))
        .filter_map(&changed)
        .collect()
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Row>() == 96);
    assert!(offset_of!(Row, state) == 8);
    assert!(offset_of!(Row, key) == 72);
    assert!(size_of::<(Key, Vec<Change>)>() == 48);
    assert!(offset_of!((Key, Vec<Change>), 1) == 24);
};
