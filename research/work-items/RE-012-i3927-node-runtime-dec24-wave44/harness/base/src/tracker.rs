use crate::{Error, bulk};
use std::{hint::black_box, panic::Location};

/// Layout stand-in: value of a watched file with the error of its last load.
#[repr(C)]
pub struct FileModTimeTracker<T> {
    value: T,
    path: String,
    checked: [u64; 3],
    error: Option<Error>,
}

impl<T> FileModTimeTracker<T> {
    #[inline]
    #[track_caller]
    pub fn reload_if_changed(&mut self) -> bool {
        self.reload(Location::caller())
    }

    /// Stand-in for 0x57d2f80.
    fn reload(&mut self, site: &'static Location<'static>) -> bool {
        let own: fn(&mut Self, &'static Location<'static>) -> bool = Self::reload;
        bulk!(self.path.as_ptr(), own as *const u8);
        black_box(site);
        black_box(self.checked[0]) == 1
    }

    #[inline]
    pub fn get(&self) -> &T {
        if let Some(e) = &self.error {
            crate::note!("Last load of FileModTimeTracker failed: {e}");
        }
        &self.value
    }
}
