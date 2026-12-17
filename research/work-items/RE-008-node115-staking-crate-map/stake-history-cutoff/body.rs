#[path = "../../../../src/node115-staking/src/snapshot/history.rs"]
pub mod history;

// Compare the actual monomorphization with the observed value stride.
// No field attribution for the opaque payload.
#[unsafe(no_mangle)]
pub fn lookup(rows: &history::StakeHistory<[u64; 9]>, clock: u64) -> Option<(&u64, &[u64; 9])> {
    rows.resolve(clock)
}

// A second range consumer lets LLVM share the B-tree search.
#[unsafe(no_mangle)]
pub fn first(
    rows: &std::collections::BTreeMap<u64, [u64; 9]>,
    end: u64,
) -> Option<(&u64, &[u64; 9])> {
    rows.range(..=end).next()
}
