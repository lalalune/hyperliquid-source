//! Indexed rows from node #115 state.rs:340. The worker at 0x5b3c230
//! stores the action at +0, the global index at +16 and the status at +32.
//! These offsets apply to the 16-byte aligned status in the RE-009 probe.

/// A position in the original group, including any preceding worker partitions.
#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub struct IndexedStatus<E> {
    pub index: usize,
    /// None represents the successful 0x1a2 tag. Other variants stay opaque.
    pub error: Option<E>,
}

#[derive(Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CheckedAction<'a, A, E> {
    pub action: &'a A,
    pub status: IndexedStatus<E>,
}

impl<'a, A, E> CheckedAction<'a, A, E> {
    /// Both worker copies skip the next check when the input already carries an error.
    #[inline]
    pub fn prepare(
        index: usize,
        action: &'a A,
        previous: Option<E>,
        check: impl FnOnce(&A) -> Option<E>,
    ) -> Self {
        let error = previous.or_else(|| check(action));
        Self {
            action,
            status: IndexedStatus { index, error },
        }
    }
}

/// Consume the prior results in action order. This models the indexed output
/// of the parallel collector. The caller supplies the check at 0x5921e20 or
/// 0x5921480. Its invocation order across native worker threads is unspecified.
///
/// # Panics
/// As in both state.rs:340 closures, unequal lengths fail before the first check.
pub fn prepare_action_group<A, E>(
    actions: &[A],
    previous: Vec<Option<E>>,
    check: impl Fn(&A) -> Option<E>,
) -> Vec<CheckedAction<'_, A, E>> {
    assert_eq!(actions.len(), previous.len());
    actions
        .iter()
        .zip(previous)
        .enumerate()
        .map(|(index, (action, prior))| CheckedAction::prepare(index, action, prior, &check))
        .collect()
}
