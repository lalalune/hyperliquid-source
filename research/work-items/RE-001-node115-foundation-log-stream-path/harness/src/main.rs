//! Caller of node115-base `stream_paths`, whose private `stream_path` is the #115 function 0x15ae430,
//! and of two source forms that do not reproduce it.
use base::{
    liner_date::Day,
    log_path::stream_paths,
    log_settings::{LogLevel, LogSettings},
};
use chrono::NaiveDate;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Rejected forms of `stream_path`, kept as controls for forms.py.
mod forms {
    use super::*;

    fn dir_name(level: &LogLevel) -> String {
        format!("{}", *level).to_lowercase()
    }

    fn match_form(
        dir: Option<&String>,
        fln: Option<String>,
        level: &LogLevel,
        day: &Day,
    ) -> Option<String> {
        match dir {
            Some(dir) => {
                let name = dir_name(level);
                Some(format!("{}/{}/{}", dir, name, *day))
            }
            None => fln,
        }
    }

    fn inline_name_form(
        dir: Option<&String>,
        fln: Option<String>,
        level: &LogLevel,
        day: &Day,
    ) -> Option<String> {
        dir.map_or(fln, |dir| {
            Some(format!("{}/{}/{}", dir, dir_name(level), *day))
        })
    }

    pub fn all(settings: &LogSettings, level: LogLevel, day: Day) -> [Option<String>; 4] {
        let dir = settings.custom_dir.as_ref();
        [
            match_form(dir, settings.err_fln.clone(), &level, &day),
            match_form(dir, settings.stdout_fln.clone(), &level, &day),
            inline_name_form(dir, settings.err_fln.clone(), &level, &day),
            inline_name_form(dir, settings.stdout_fln.clone(), &level, &day),
        ]
    }
}

fn main() {
    let settings = black_box(LogSettings {
        level: LogLevel::Info,
        err_fln: None,
        stdout_fln: None,
        throttle: false,
        log_to_stdout: true,
        n_overflow_files: 0,
        custom_dir: None,
    });
    let day = NaiveDate::from_ymd_opt(black_box(2025), 1, 1).unwrap();
    // An indirect call keeps ThinLTO from importing the only user of the private function.
    let paths = black_box(stream_paths as fn(&LogSettings, LogLevel, Day) -> _);
    black_box(paths(&settings, black_box(LogLevel::Warn), Day(day)));
    let forms = black_box(forms::all as fn(&LogSettings, LogLevel, Day) -> _);
    black_box(forms(&settings, black_box(LogLevel::Warn), Day(day)));
}
