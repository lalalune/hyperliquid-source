//! Name check shared by four `/info` request wrappers (`abci_state_info_handler.rs:53`).
//!
//! Node #115 `0x2968470`, `0x2968810`, `0x2968b40` and `0x2968e70`. The wrapper owns the name,
//! rejects it before creating the inner future, and otherwise returns the inner reply unchanged.

use crate::save_l4_snapshots::name_is_accepted;

/// Error tag written for a rejected name (`mov bp, 0x158`).
pub const NAME_TOO_LONG_TAG: u16 = 344;

/// Forwards `name` to `inner`, or returns `too_long` without calling it.
pub fn forward_named<T, E>(
    name: String,
    too_long: E,
    inner: impl FnOnce(String) -> Result<T, E>,
) -> Result<T, E> {
    if name_is_accepted(&name) {
        inner(name)
    } else {
        Err(too_long)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_is_inclusive_and_counts_bytes() {
        let length = |name: String| forward_named(name, NAME_TOO_LONG_TAG, |n| Ok(n.len()));
        assert_eq!(length(String::new()), Ok(0));
        assert_eq!(length("x".repeat(100)), Ok(100));
        assert_eq!(length("x".repeat(101)), Err(344));
        assert_eq!(length("\u{e9}".repeat(50)), Ok(100));
        assert_eq!(length("\u{e9}".repeat(51)), Err(344));
    }

    #[test]
    fn rejected_names_never_reach_the_inner_request() {
        let mut calls = 0;
        let reply = forward_named("x".repeat(101), NAME_TOO_LONG_TAG, |_| {
            calls += 1;
            Ok(())
        });
        assert_eq!((reply, calls), (Err(344), 0));
    }

    #[test]
    fn inner_replies_pass_through() {
        assert_eq!(forward_named("a".into(), 344, |name| Ok(name + "b")), Ok("ab".to_owned()));
        assert_eq!(forward_named("a".into(), 344, |_| Err::<(), _>(7)), Err(7));
    }
}
