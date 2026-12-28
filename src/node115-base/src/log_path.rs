//! Log stream path selection at node #115 0x15ae430, called four times by the
//! `base/src/log/handle.rs` configuration builder 0x15a3b90.
use crate::{
    liner_date::Day,
    log_settings::{LogLevel, LogSettings},
};

/// 0x16035e0 (58 B) hands the value to the Debug formatter reached through 0x15eadd0.
impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Directory name of a level's streams, inlined at 0x15ae460..0x15ae4ac.
fn dir_name(level: &LogLevel) -> String {
    format!("{}", *level).to_lowercase()
}

/// With a custom directory a stream goes to `<dir>/<level in lowercase>/<YYYYMMDD>`
/// and its configured filename is dropped. Otherwise the filename is returned unchanged.
pub(crate) fn stream_path(
    custom_dir: Option<&String>,
    fln: Option<String>,
    level: &LogLevel,
    day: &Day,
) -> Option<String> {
    custom_dir.map_or(fln, |dir| {
        let name = dir_name(level);
        Some(format!("{}/{}/{}", dir, name, *day))
    })
}

/// Error and standard output streams of one level on one day.
#[must_use]
pub fn stream_paths(
    settings: &LogSettings,
    level: LogLevel,
    day: Day,
) -> (Option<String>, Option<String>) {
    let custom_dir = settings.custom_dir.as_ref();
    (
        stream_path(custom_dir, settings.err_fln.clone(), &level, &day),
        stream_path(custom_dir, settings.stdout_fln.clone(), &level, &day),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn day(y: i32, m: u32, d: u32) -> Day {
        Day(NaiveDate::from_ymd_opt(y, m, d).unwrap())
    }

    #[test]
    fn custom_dir_replaces_the_filename() {
        let dir = "/var/log/hl".to_string();
        for fln in [None, Some(String::new()), Some("err".to_string())] {
            assert_eq!(
                stream_path(Some(&dir), fln, &LogLevel::Error, &day(2025, 3, 9)).as_deref(),
                Some("/var/log/hl/error/20250309")
            );
        }
    }

    #[test]
    fn an_empty_custom_dir_is_still_present() {
        let path = stream_path(
            Some(&String::new()),
            None,
            &LogLevel::Debug,
            &day(1970, 1, 1),
        );
        assert_eq!(path.as_deref(), Some("/debug/19700101"));
    }

    #[test]
    fn without_a_custom_dir_the_filename_moves_through() {
        assert_eq!(
            stream_path(None, None, &LogLevel::Info, &day(2024, 2, 29)),
            None
        );
        let fln = "stdout".to_string();
        let allocation = fln.as_ptr();
        let out = stream_path(None, Some(fln), &LogLevel::Info, &day(2024, 2, 29)).unwrap();
        assert_eq!((out.as_str(), out.as_ptr()), ("stdout", allocation));
    }
}
