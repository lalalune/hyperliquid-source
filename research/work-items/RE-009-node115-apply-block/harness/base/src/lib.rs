//! Parts of the shared base crate that the block application uses.
/// Repeats a statement, which makes a stand-in body too large to be inlined.
#[macro_export]
macro_rules! repeated {
    ($s:expr) => { repeated!(@ $s; 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0) };
    (@ $s:expr; $($n:literal)*) => { $({ let _ = $n; $s; })* };
}

pub mod blocking;
pub mod depth;
pub mod l1_map;
pub mod log;
pub mod shared;
pub mod zip_equal;

use chrono::{DateTime, Utc};
use std::{marker::PhantomData, sync::LazyLock};

unsafe extern "Rust" {
    fn build_mode_text() -> String;
    fn append_line(state: &mut [u64; 44], at: &DateTime<Utc>, item: *const u8, len: usize);
}

/// Build mode text, forced where it is first needed.
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| unsafe { build_mode_text() });

pub fn build_mode() -> &'static String {
    LazyLock::force(&BUILD_MODE)
}

/// Rolling record file of one item type.
#[repr(C)]
pub struct Records<T> {
    state: [u64; 44],
    items: PhantomData<T>,
}

impl<T> Records<T> {
    /// The body stands in for the real writer; it is only too large to be inlined.
    pub fn push(&mut self, at: &DateTime<Utc>, item: &T) {
        repeated!(unsafe { append_line(&mut self.state, at, (item as *const T).cast(), size_of::<T>()) });
    }
}
