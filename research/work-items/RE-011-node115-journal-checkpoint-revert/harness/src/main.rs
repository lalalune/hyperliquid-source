//! Out-of-line instantiation of the published revm-context 41.0.0 journal revert, for a static
//! comparison with Linux x86-64 node #115. The executable is built for its objects and never run.
use revm_context::{journaled_state::JournalCheckpoint, JournalEntry, JournalInner};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub static CHECKPOINT_REVERT: fn(&mut JournalInner<JournalEntry>, JournalCheckpoint) =
    JournalInner::<JournalEntry>::checkpoint_revert;

fn main() {
    std::hint::black_box(&CHECKPOINT_REVERT);
}
