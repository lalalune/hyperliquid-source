/// File modification time at 0x15027d0. Fractional seconds are discarded.
///
/// # Errors
/// Metadata errors, pre-epoch dates and seconds beyond u32::MAX propagate.
pub fn modified_time(path: &str) -> anyhow::Result<chrono::NaiveDateTime> {
    let time = std::fs::metadata(path)?.modified()?;
    let seconds = u32::try_from(time.duration_since(std::time::UNIX_EPOCH)?.as_secs())?;
    // The full unsigned 32-bit second range is representable by Chrono.
    Ok(chrono::DateTime::from_timestamp(i64::from(seconds), 0)
        .unwrap()
        .naive_utc())
}
