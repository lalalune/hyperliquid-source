//! File age at #115 0x1505b70 and the directory reduction at 0x1567c10.
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

fn elapsed_seconds(duration: Duration) -> f64 {
    let age = duration.as_secs() as f64 + f64::from(duration.subsec_micros()) / 1_000_000.0;
    if !age.is_finite() { 0.0 } else { age }
}

/// Seconds since last modification, truncating the fractional part to microseconds.
///
/// # Errors
/// The metadata or timestamp is unavailable, or the file is dated in the future.
pub fn fod_age(path: &str) -> anyhow::Result<f64> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| anyhow::anyhow!("fod_age metadata {path}: {error}"))?;
    let modified = metadata
        .modified()
        .map_err(|error| anyhow::anyhow!("fod_age could not get file mtime {path}: {error}"))?;
    let elapsed = SystemTime::now()
        .duration_since(modified)
        .map_err(|error| {
            anyhow::anyhow!(
                "fod_age could not convert file mtime to SystemDuration {path}: {error}"
            )
        })?;
    Ok(elapsed_seconds(elapsed))
}

fn earlier(a: &f64, b: &f64) -> std::cmp::Ordering {
    a.partial_cmp(b).unwrap_or_else(|| a.total_cmp(b))
}

/// Input to the age check. Names describe the observed branches.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum FileOrDirectory {
    File(String),
    Directory(String),
}

impl FileOrDirectory {
    /// The directory branch consumes the sorted, unique paths supplied by
    /// the listing helper. Failed entry lookups do not participate in the
    /// minimum. An empty listing also falls back to the directory itself.
    ///
    /// # Errors
    /// The file or fallback directory age cannot be read.
    pub fn age_with_listing(
        &self,
        list: impl FnOnce(&str) -> BTreeSet<String>,
    ) -> anyhow::Result<f64> {
        match self {
            Self::File(path) => fod_age(path),
            Self::Directory(path) => {
                let entries = list(path);
                entries
                    .iter()
                    .filter_map(|name| fod_age(name).ok())
                    .min_by(earlier)
                    .map_or_else(|| fod_age(path), Ok)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractions_are_truncated_before_adding_seconds() {
        for (nanos, fraction) in [
            (0, 0.0),
            (999, 0.0),
            (1000, 0.000001),
            (1999, 0.000001),
            (999_999_999, 0.999999),
        ] {
            assert_eq!(elapsed_seconds(Duration::new(2, nanos)), 2.0 + fraction);
        }
        assert_eq!(elapsed_seconds(Duration::MAX), u64::MAX as f64);
    }
}
