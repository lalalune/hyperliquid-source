//! node 115 0x1552ab0: derived PartialEq of the base logger settings (src/node115-base/src/log_settings.rs).

/// Logger verbosity level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

/// Logger configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogSettings {
    pub level: LogLevel,
    pub err_fln: Option<String>,
    pub stdout_fln: Option<String>,
    pub throttle: bool,
    pub log_to_stdout: bool,
    #[cfg(not(feature = "eq"))]
    pub n_overflow_files: u32,
    /// Control: a 64-bit overflow count.
    #[cfg(feature = "eq")]
    pub n_overflow_files: u64,
    pub custom_dir: Option<String>,
}

/// Three comparisons, as at 0x1544bf1, 0x1544f6a and 0x1544fd3.
#[inline(never)]
pub fn changed(a: &LogSettings, b: &LogSettings, c: &LogSettings) -> u8 {
    (a != b) as u8 | (((b != c) as u8) << 1) | (((a != c) as u8) << 2)
}
