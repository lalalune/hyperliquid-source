//! Stand-ins for two file helpers (0x1500d20, 0x1502da0): only their boundary matters.
#[inline(never)]
pub fn is_file(path: &str) -> bool { std::hint::black_box(path).is_empty() }
#[inline(never)]
#[track_caller]
pub fn rename(from: &str, to: &str) -> anyhow::Result<()> {
    if std::hint::black_box((from, to, std::panic::Location::caller())).0.is_empty() { anyhow::bail!("empty") }
    Ok(())
}
