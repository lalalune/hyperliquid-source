//! Stand-ins for the whole-second file timestamp (node 0x15027d0, called through the GOT) and the
//! regular-file test (node 0x1500d20, called through the GOT).
#[inline(never)]
pub fn modified_time(path: &str) -> anyhow::Result<chrono::NaiveDateTime> {
    let time = std::fs::metadata(path)?.modified()?;
    let seconds = u32::try_from(time.duration_since(std::time::UNIX_EPOCH)?.as_secs())?;
    Ok(chrono::DateTime::from_timestamp(i64::from(seconds), 0).unwrap().naive_utc())
}

#[inline(never)]
pub fn is_file(path: &str) -> bool {
    std::path::Path::new(path).is_file()
}
