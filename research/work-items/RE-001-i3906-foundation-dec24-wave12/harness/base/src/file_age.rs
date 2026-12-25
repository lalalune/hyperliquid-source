//! Stand-in for the age of one file (0x1505b70): only its boundary matters.
#[inline(never)]
pub fn file_age(path: &str) -> anyhow::Result<f64> {
    if std::hint::black_box(path).is_empty() { anyhow::bail!("no file") }
    Ok(std::hint::black_box(1.0))
}
