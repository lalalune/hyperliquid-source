//! Base crate stand-in for the s3 mv comparison: shared base modules plus shell.
#[path = "src/cadence.rs"]
pub mod cadence;
#[path = "src/curl.rs"]
pub mod curl;
#[path = "src/sleep_retry.rs"]
pub mod sleep_retry;
#[path = "src/shell.rs"]
pub mod shell;
