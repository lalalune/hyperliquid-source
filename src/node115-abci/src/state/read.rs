//! The direct reader at 0x422e410 returns a tag and one owned pointer.
//! The wrapper at 0x564a680 tests AL bit zero before forwarding RDX.
//! This is a safe model of the two outcomes, not a wire format or FFI type.

/// An opaque checkpoint reader supplies either the state or its diagnostic.
/// The one-byte tag models the observed test. The original Rust type is unknown.
#[repr(u8)]
pub enum StateRead<S, E> {
    Loaded(Box<S>),
    Failed(E),
}

impl<S, E: std::fmt::Debug> StateRead<S, E> {
    /// Preserve the caller's location for the unwrap diagnostic, separately
    /// from the location supplied to the reader.
    #[inline]
    #[track_caller]
    pub fn into_state(self) -> Box<S> {
        match self {
            Self::Loaded(state) => Ok(state),
            Self::Failed(error) => Err(error),
        }
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::StateRead;
    use std::cell::Cell;

    #[test]
    fn forwards_the_owned_pointer() {
        let state = Box::new(37u64);
        let before = std::ptr::from_ref(&*state);
        let after = StateRead::<_, String>::Loaded(state).into_state();
        assert_eq!(before, std::ptr::from_ref(&*after));
    }

    #[test]
    fn unwind_drops_the_diagnostic_once() {
        #[derive(Debug)]
        struct Diagnostic<'a>(&'a Cell<usize>);
        impl Drop for Diagnostic<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let count = Cell::new(0);
        let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            StateRead::<u64, _>::Failed(Diagnostic(&count)).into_state()
        }))
        .unwrap_err();
        let message = error.downcast_ref::<String>().unwrap();
        assert!(message.starts_with("called `Result::unwrap()` on an `Err` value: Diagnostic"));
        assert_eq!(count.get(), 1);
    }
}
