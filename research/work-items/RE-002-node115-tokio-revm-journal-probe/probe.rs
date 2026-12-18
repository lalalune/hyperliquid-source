use revm_context_interface::journaled_state::entry::{JournalEntry,JournalEntryTr};
#[no_mangle]
pub fn take_journal() -> *const () {
    std::hint::black_box(<JournalEntry as JournalEntryTr>::revert as *const ())
}
