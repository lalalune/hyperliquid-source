//! Recorder edges in four #115 hash_signature_tracker callers. Each method
//! starts at its own branch, after the caller has reached that block.
use crate::overflow_event::{Kind, Site, record_at};

const FILE: &str = "l1/src/abci/hash_signature_tracker.rs";

#[derive(Clone, Copy)]
pub enum Tracker {
    K10,
    K11,
}

impl Tracker {
    fn report(self, line: u32) {
        let kind = match self {
            Self::K10 => Kind::K10,
            Self::K11 => Kind::K11,
        };
        record_at(kind, Site { file: FILE, line });
    }

    /// The first word of the helper result is tested with NEG/JO.
    /// Zero skips a later deallocation but still emits an event.
    pub fn observe_result_word(self, word: u64) {
        if word != 1 << 63 {
            self.report(107);
        }
    }

    /// Two packed byte comparisons feed one 16-bit mask at the second site.
    pub fn observe_pair(self, left: &[u8; 32], right: &[u8; 32]) {
        if left != right {
            self.report(123);
        }
    }
}
