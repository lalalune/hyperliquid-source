//! The tracker of a configuration file. MIT.
use crate::{is_file, log, read, report, Chain, File, LimitedDisplay, LogFields};

/// 0x90 bytes, in the drop order of `0x56378d0`.
pub struct FileModTimeTracker<T> {
    pub path: String,
    pub value: T,
    pub period: f64,
    pub checked: (u64, u32),
    pub error: Option<anyhow::Error>,
    pub modified: (u64, u32),
}

impl<T> FileModTimeTracker<T> {
    /// As in `0x565c340`: warn while the last load failed, and return the last good value.
    pub fn value(&self) -> &T {
        if let Some(error) = &self.error {
            report(LogFields::default(), format_args!("{}", LimitedDisplay(format_args!("Last load of FileModTimeTracker failed: {error}"))));
        }
        &self.value
    }
}

impl<T: Default + From<String>> FileModTimeTracker<T> {
    /// Stand-in for `0x57d25e0`, in outline only.
    #[track_caller]
    pub fn load(file: File) -> anyhow::Result<Self> {
        let text = read(&file.path, &Chain::Local)?;
        log(format_args!("{}", std::panic::Location::caller()));
        Ok(Self { path: file.path, value: T::from(text), period: 5.0, checked: (0, 0), error: None, modified: (0, 0) })
    }

    /// Stand-in for `0x57d2200`, in outline only. Not `inline(never)`: rustc would export it, and
    /// the target calls it directly.
    #[track_caller]
    pub fn new(file: File, chain: &Chain) -> Self {
        let (value, error) = if is_file(&file.path) {
            match read(&file.path, chain) {
                Ok(text) => (T::from(text), None),
                Err(error) => {
                    log(format_args!("could not load file, using default: {error}"));
                    (T::default(), Some(error))
                }
            }
        } else {
            if file.required {
                read(&file.path, chain).unwrap();
            }
            (T::default(), None)
        };
        Self { path: file.path, value, period: 5.0, checked: (0, 0), error, modified: (0, 0) }
    }
}
