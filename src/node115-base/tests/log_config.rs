//! Caller-level invariants at node #115 0x15a3b90.
use node115_base::liner_date::Day;
use node115_base::log_config::{Destination, Logger, PATTERN, ROLL_LIMIT, loggers};
use node115_base::log_settings::{Crate, LogLevel, LogSettings};
use node115_base::time::from_unix_millis;

fn day() -> Day {
    Day(from_unix_millis(1_709_164_800_000).unwrap().date())
}

fn settings() -> LogSettings {
    LogSettings {
        level: LogLevel::Info,
        stdout_fln: None,
        err_fln: None,
        custom_dir: None,
        n_overflow_files: 3,
        log_to_stdout: false,
        throttle: false,
    }
}

fn file(path: &str, count: u32) -> Destination {
    Destination::RollingFile {
        path: path.into(),
        overflow_pattern: format!("{path}_overflow{{}}"),
        count,
    }
}

#[test]
fn live_defaults_separate_only_trade() {
    let plans = loggers(&settings(), "/node", day(), true);
    assert_eq!(plans.len(), 13);
    assert_eq!(plans[1].name, "peri_base");
    assert_eq!(plans[10].name, "net_utils");
    assert_eq!(plans[12].name, "evm_rpc");
    for (i, plan) in plans.iter().enumerate() {
        let group = if i == 5 { "trade" } else { "infra" };
        assert_eq!(plan.name, Crate::ALL[i].log_name());
        assert_eq!(plan.error.name, format!("err_appender_{}", plan.name));
        assert_eq!(plan.warn.name, format!("warn_appender_{}", plan.name));
        assert_eq!(plan.level, LogLevel::Info);
        assert_eq!(plan.error.threshold, Some(LogLevel::Error));
        assert_eq!(plan.warn.threshold, None);
        assert_eq!(
            plan.error.destination,
            file(&format!("/node/data/log/{group}/error/20240229"), 3)
        );
        assert_eq!(
            plan.warn.destination,
            file(&format!("/node/data/log/{group}/warn/20240229"), 3)
        );
    }
    assert_eq!(PATTERN.len(), 48);
    assert_eq!(ROLL_LIMIT, 0xc800000);
}

#[test]
fn custom_directory_applies_to_missing_filenames_even_in_console_mode() {
    for is_live in [false, true] {
        for log_to_stdout in [false, true] {
            let mut cfg = settings();
            cfg.log_to_stdout = log_to_stdout;
            cfg.custom_dir = Some(String::new());
            cfg.n_overflow_files = u32::MAX;
            for row in loggers(&cfg, "ignored", day(), is_live) {
                assert_eq!(row.warn.destination, file("/warn/20240229", u32::MAX));
                assert_eq!(row.error.destination, file("/error/20240229", u32::MAX));
            }
        }
    }
}

#[test]
fn console_needs_no_explicit_file_or_directory() {
    let mut cfg = settings();
    for live in [false, true] {
        cfg.log_to_stdout = live;
        let rows = loggers(&cfg, "root", day(), live);
        assert!(
            rows.iter()
                .all(|row| row.warn.destination == Destination::Console
                    && row.error.destination == Destination::Console)
        );
        cfg.throttle = !cfg.throttle;
        assert_eq!(rows, loggers(&cfg, "root", day(), live));
    }
}

#[test]
fn explicit_files_skip_directory_and_preserve_empty_strings() {
    let mut cfg = settings();
    cfg.custom_dir = Some("custom/".into());
    cfg.stdout_fln = Some("stdout".into());
    cfg.n_overflow_files = 0;
    let [Logger { warn, error, .. }, ..] = loggers(&cfg, "root", day(), false);
    assert_eq!(warn.destination, file("stdout", 0));
    assert_eq!(error.destination, file("custom//error/20240229", 0));
    cfg.stdout_fln = None;
    cfg.err_fln = Some(String::new());
    let [Logger { warn, error, .. }, ..] = loggers(&cfg, "root", day(), false);
    assert_eq!(warn.destination, file("custom//warn/20240229", 0));
    assert_eq!(error.destination, file("", 0));
}

#[test]
fn live_mode_rejects_each_explicit_file_before_directory_resolution() {
    for field in [0, 1] {
        for log_to_stdout in [false, true] {
            let mut cfg = settings();
            cfg.custom_dir = Some("custom".into());
            cfg.log_to_stdout = log_to_stdout;
            if field == 0 {
                cfg.err_fln = Some(String::new());
            } else {
                cfg.stdout_fln = Some("x".into());
            }
            let panic =
                std::panic::catch_unwind(|| loggers(&cfg, "root", day(), true)).unwrap_err();
            assert_eq!(
                panic.downcast_ref::<&str>(),
                Some(&"assertion failed: !is_live")
            );
        }
    }
}
