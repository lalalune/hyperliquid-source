#![forbid(unsafe_code)]
//! Clean-room reconstruction of Linux x86-64 node #115
//! `FileModTimeTracker<Multiplier>::load_or_default` at `0x477dea0..0x477e298`
//! (`1,016` bytes, called directly by `RateBuckets::ip` at `0x4784130`, Refs `#3911`).

use base::{FileModTimeTracker, TrackedPath};
use serde::{Deserialize, Serialize};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// IP rate-limiter alert configuration (`0x64 = 100` default threshold).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Multiplier {
    pub bucket_limit_mult_threshold: u64,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<FileModTimeTracker<Multiplier>>() == 0x50);
    assert!(size_of::<Option<FileModTimeTracker<Multiplier>>>() == 0x50);
    assert!(offset_of!(FileModTimeTracker<Multiplier>, path) == 0x00);
    assert!(offset_of!(FileModTimeTracker<Multiplier>, value) == 0x18);
    assert!(offset_of!(FileModTimeTracker<Multiplier>, checks) == 0x20);
    assert!(offset_of!(FileModTimeTracker<Multiplier>, error) == 0x38);
    assert!(offset_of!(FileModTimeTracker<Multiplier>, modified) == 0x40);
};

#[inline(never)]
pub fn ip_alert_config(file: TrackedPath) -> FileModTimeTracker<Multiplier> {
    FileModTimeTracker::load_or_default(file, || Multiplier {
        bucket_limit_mult_threshold: 100,
    })
}

fn main() {
    black_box(ip_alert_config as fn(TrackedPath) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn tracker_layout_matches_node115_0x477dea0() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<FileModTimeTracker<Multiplier>>(), 0x50);
        assert_eq!(offset_of!(FileModTimeTracker<Multiplier>, path), 0x00);
        assert_eq!(offset_of!(FileModTimeTracker<Multiplier>, value), 0x18);
        assert_eq!(offset_of!(FileModTimeTracker<Multiplier>, checks), 0x20);
        assert_eq!(offset_of!(FileModTimeTracker<Multiplier>, error), 0x38);
        assert_eq!(offset_of!(FileModTimeTracker<Multiplier>, modified), 0x40);
    }

    #[test]
    fn creates_missing_default_and_loads_existing_json() {
        let dir = std::env::temp_dir().join(format!("hl115-fmt477-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ip_rate_limiter_alert_config.json");
        let path_s = file.to_string_lossy().into_owned();

        // Missing with create=true writes default 100
        let t1 = ip_alert_config(TrackedPath {
            path: path_s.clone(),
            create: true,
        });
        assert_eq!(t1.value.bucket_limit_mult_threshold, 100);
        assert!(t1.error.is_none());
        assert!(file.is_file());

        // Existing valid file loads custom threshold
        fs::write(&file, r#"{"bucket_limit_mult_threshold":250}"#).unwrap();
        let t2 = ip_alert_config(TrackedPath {
            path: path_s.clone(),
            create: true,
        });
        assert_eq!(t2.value.bucket_limit_mult_threshold, 250);
        assert!(t2.error.is_none());

        // Corrupt existing file falls back to default 100 with Some(error)
        fs::write(&file, b"{corrupt").unwrap();
        let t3 = ip_alert_config(TrackedPath {
            path: path_s,
            create: true,
        });
        assert_eq!(t3.value.bucket_limit_mult_threshold, 100);
        assert!(t3.error.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
