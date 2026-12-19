//! Node 0x57d2200, kept in its own module (and so its own codegen unit) apart from the loader 0x57d25e0:
//! the node calls the loader directly while the loader keeps its sret return in rax.
use crate::build_mode::build_mode;
use crate::file_mod_time_tracker::{load_ip_config, FileModTimeTracker, IpConfig};
use crate::file_reader::write_to_file;
use crate::limited_display::LimitedDisplay;
use crate::report::{report, Fields};
use crate::time::is_file;
use chrono::NaiveDateTime;

/// The by-value argument of 0x57d2200: a path and a flag that asks for the default to be written out.
pub struct FileSpec {
    pub path: String,
    pub create: bool,
}

/// Node 0x57d2200. The caller's Location arrives in rcx; it reaches the loader and the writer as
/// their last argument and is the Location of the unwrap panic.
#[inline(never)]
#[track_caller]
pub fn load_or_default(spec: FileSpec, chain: &u8) -> FileModTimeTracker<IpConfig> {
    let tag = std::panic::Location::caller() as *const _ as u64;
    let create = spec.create;
    if !is_file(&spec.path) {
        let value = IpConfig::empty(*chain);
        // One build-mode force per route: with a single force before the branch the probe tests the
        // Once state before the flag, the node tests the flag first (0x57d22b4).
        if create {
            build_mode();
            write_to_file(&value, &spec.path, tag).unwrap();
        } else {
            build_mode();
        }
        return FileModTimeTracker { path: spec.path, value, interval_secs: 5.0, last_check: None, error: None, mtime: NaiveDateTime::default() };
    }
    let copy = spec.path.clone();
    // A closure: the report's Location is the literal file_mod_time_tracker.rs:119:17, not the caller's.
    load_ip_config(spec.path, tag).unwrap_or_else(move |error| {
        report(
            Fields(None, 0, 0, 0, 0, 0, 0),
            format_args!("{}", LimitedDisplay(format_args!("could not load file, using default value. Error: {error}"))),
        );
        FileModTimeTracker { path: copy, value: IpConfig::empty(*chain), interval_secs: 5.0, last_check: None, error: Some(error), mtime: NaiveDateTime::default() }
    })
}
