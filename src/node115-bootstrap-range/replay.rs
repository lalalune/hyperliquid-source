//! Selected bootstrap join and worker return paths in node #115.
//! The caller supplies post-call state. No pointers are dereferenced here.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatch {
    ForwardTag(u8),
    ClearFlags,
    CallWorker,
}

/// At the common join, the incoming tag takes precedence over owner presence.
pub fn dispatch(tag: u8, first_owner: u64) -> Dispatch {
    if tag != 0x44 {
        Dispatch::ForwardTag(tag)
    } else if first_owner == 0 {
        Dispatch::ClearFlags
    } else {
        Dispatch::CallWorker
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    /// Decrement the owners at +0x238 then +0x240, calling each slot's
    /// helper only if that decrement produces zero.
    ReleasePair,
    /// Pass the field at +0x2b0 to the direct helper.
    Nested,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerReturn {
    /// Suspend before cleanup or the common flag clear.
    Pending,
    /// After normal cleanup, clear the three bytes at +0x220..=0x222.
    ClearFlags(Cleanup),
    /// Transfer to the shared payload path after normal cleanup.
    ForwardTag(Cleanup, u8),
}

/// Project the result byte at output+0 and the state byte at frame+0x450.
/// The state is sampled after the worker, not its initial zero on fresh entry.
pub fn worker_return(tag: u8, state: u8) -> WorkerReturn {
    if tag == 0x45 {
        return WorkerReturn::Pending;
    }
    let cleanup = match state {
        0 => Cleanup::ReleasePair,
        3 => Cleanup::Nested,
        _ => Cleanup::None,
    };
    if tag == 0x44 {
        WorkerReturn::ClearFlags(cleanup)
    } else {
        WorkerReturn::ForwardTag(cleanup, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_does_not_poll_an_absent_owner_or_a_forwarded_tag() {
        assert_eq!(dispatch(0x44, 0), Dispatch::ClearFlags);
        assert_eq!(dispatch(0x44, u64::MAX), Dispatch::CallWorker);
        assert_eq!(dispatch(0x45, 1), Dispatch::ForwardTag(0x45));
    }

    #[test]
    fn pending_bypasses_even_the_pair_release() {
        assert_eq!(worker_return(0x45, 0), WorkerReturn::Pending);
        assert_eq!(
            worker_return(0x44, 0),
            WorkerReturn::ClearFlags(Cleanup::ReleasePair)
        );
        assert_eq!(
            worker_return(0x46, 3),
            WorkerReturn::ForwardTag(Cleanup::Nested, 0x46)
        );
        assert_eq!(
            worker_return(0x44, 4),
            WorkerReturn::ClearFlags(Cleanup::None)
        );
    }
}
