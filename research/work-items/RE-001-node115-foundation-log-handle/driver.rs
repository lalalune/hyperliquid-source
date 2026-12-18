use chrono::NaiveDate;
use node115_base::log_settings::LogSettings;
use rustc_hash::FxHashMap;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The cleanup constrains the row stride, vector offset and element size.
// These are layout witnesses. Neither the key nor the scalar is identified.
#[derive(Default)]
struct Throttle {
    _entries: FxHashMap<[u64; 3], (Vec<[u32; 3]>, [u64; 4])>,
    _scalar: usize,
}

struct Handle {
    settings: LogSettings,
    handle: log4rs::Handle,
    throttle: Option<Throttle>,
    day: NaiveDate,
}

fn utc_day() -> NaiveDate {
    chrono::Utc::now().date_naive()
}

// ABI and unwind boundary only. No attempt to reproduce 0x15a3b90's
// choice of output streams, filters, appenders or paths.
#[inline(never)]
fn configure(settings: &LogSettings, day: NaiveDate) -> log4rs::Config {
    black_box((settings, day));
    let root = log4rs::config::Root::builder().build(log::LevelFilter::Off);
    log4rs::Config::builder().build(root).unwrap()
}

#[inline(never)]
fn open_log(settings: LogSettings) -> Handle {
    let day = utc_day();
    let config = configure(&settings, day);
    let throttle = settings.throttle.then(Throttle::default);
    let handle = log4rs::init_config(config).unwrap();
    Handle {
        settings,
        handle,
        throttle,
        day,
    }
}

fn main() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Handle>(), 136);
    assert_eq!(size_of::<log4rs::Config>(), 80);
    assert_eq!(size_of::<Option<Throttle>>(), 40);
    assert_eq!(offset_of!(Handle, settings), 0);
    assert_eq!(offset_of!(Handle, handle), 80);
    assert_eq!(offset_of!(Handle, throttle), 88);
    assert_eq!(offset_of!(Handle, day), 128);
    black_box(open_log as *const ());
    black_box(configure as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_base::log_settings::LogLevel;

    // Registration is process-global. Run each test in its own process.
    fn registration(throttle: bool) {
        main();
        let settings = LogSettings {
            level: LogLevel::Info,
            err_fln: None,
            stdout_fln: Some(String::new()),
            throttle,
            log_to_stdout: false,
            n_overflow_files: 1,
            custom_dir: Some("logs".into()),
        };
        let before = utc_day();
        let log = open_log(settings.clone());
        let after = utc_day();
        assert!(log.day == before || log.day == after);
        assert_eq!(log.settings, settings);
        assert_eq!(log.throttle.is_some(), throttle);
        if let Some(t) = &log.throttle {
            assert_eq!(t._entries.capacity(), 0);
            assert_eq!(t._scalar, 0);
        }
        let result = std::panic::catch_unwind(|| open_log(settings));
        let Err(err) = result else {
            panic!("second registration succeeded")
        };
        assert!(
            err.downcast_ref::<String>()
                .unwrap()
                .contains("SetLoggerError")
        );
    }

    #[test]
    fn registration_in_fresh_processes() {
        const KEY: &str = "LOGPROBE_TEST_THROTTLE";
        if let Ok(value) = std::env::var(KEY) {
            registration(value.parse().unwrap());
            return;
        }
        for enabled in [false, true] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::registration_in_fresh_processes"])
                .env(KEY, enabled.to_string())
                .status()
                .unwrap();
            assert!(status.success(), "throttle={enabled}");
        }
    }
}
