#![no_std]

use node115_write_progress::{COMPLETE, PENDING, Progress, TRANSFORM};

/// Continuation selected after the common cleanup call at 0x2b7b129.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterRelease {
    PendingFallback,
    WriteFinished,
}

/// Conditional effects after the inner write loop. The tag is the byte
/// stored at +0x240 before the optional poll. Helper addresses are ELF VAs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteExit {
    /// +0x240 receives 3 and the three enclosing state stores receive 3.
    Suspend,
    Release {
        tag: u8,
        count_after: u64,
        zero_helper: Option<u64>,
        next: AfterRelease,
    },
}

/// Project the sender through 0x2b7b132 assuming normal helper returns.
/// Only PENDING consumes the low byte of the poll result. The variant
/// byte (+0x168) and count (observed by LOCK DEC) apply only on release.
/// No atomic operation or external call is performed. None means the
/// transition does not reach the common +0x240 store on this step.
pub fn write_exit(
    progress: &Progress,
    poll_result: u64,
    variant: u8,
    count: u64,
) -> Option<WriteExit> {
    let (tag, next) = match progress.route {
        PENDING if poll_result as u8 != 0 => return Some(WriteExit::Suspend),
        PENDING => (3, AfterRelease::PendingFallback),
        COMPLETE | TRANSFORM => (1, AfterRelease::WriteFinished),
        _ => return None,
    };
    let count_after = count.wrapping_sub(1);
    let zero_helper = match (count_after, variant) {
        (0, 0) => Some(0x5ce86d0),
        (0, _) => Some(0x5ce8da0),
        _ => None,
    };
    Some(WriteExit::Release {
        tag,
        count_after,
        zero_helper,
        next,
    })
}
