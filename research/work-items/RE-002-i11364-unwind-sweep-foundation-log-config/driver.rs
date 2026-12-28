//! Offline assembly probe. Run only in a fresh scratch directory.
use log::{Level, LevelFilter, Record};
use log4rs::{
    append::{
        Append,
        console::ConsoleAppender,
        rolling_file::{
            RollingFileAppender,
            policy::compound::{
                CompoundPolicy, roll::fixed_window::FixedWindowRoller, trigger::size::SizeTrigger,
            },
        },
    },
    config::{Appender, Config, Logger, Root},
    encode::pattern::PatternEncoder,
    filter::{Response, threshold::ThresholdFilter},
};
use node115_base::{
    liner_date::Day,
    log_config::{self, Destination, PATTERN, ROLL_LIMIT, loggers},
    log_settings::{LogLevel, LogSettings},
    time::from_unix_millis,
};

fn level(l: LogLevel) -> LevelFilter {
    match l {
        LogLevel::Error => LevelFilter::Error,
        LogLevel::Warn => LevelFilter::Warn,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Debug => LevelFilter::Debug,
    }
}
fn appender(plan: log_config::Appender) -> Appender {
    let encoder = Box::new(PatternEncoder::new(PATTERN));
    let sink: Box<dyn Append> = match plan.destination {
        Destination::Console => Box::new(ConsoleAppender::builder().encoder(encoder).build()),
        Destination::RollingFile {
            path,
            overflow_pattern,
            count,
        } => {
            let roller = FixedWindowRoller::builder()
                .build(&overflow_pattern, count)
                .unwrap();
            let policy =
                CompoundPolicy::new(Box::new(SizeTrigger::new(ROLL_LIMIT)), Box::new(roller));
            Box::new(
                RollingFileAppender::builder()
                    .encoder(encoder)
                    .build(path, Box::new(policy))
                    .unwrap(),
            )
        }
    };
    let mut builder = Appender::builder();
    if let Some(l) = plan.threshold {
        builder = builder.filter(Box::new(ThresholdFilter::new(level(l))));
    }
    builder.build(plan.name, sink)
}
#[inline(never)]
fn configure(settings: &LogSettings, day: Day, live: bool) -> Config {
    let mut cfg = Config::builder();
    for plan in loggers(settings, "root", day, live) {
        let logger = Logger::builder()
            .appender(plan.error.name.clone())
            .appender(plan.warn.name.clone())
            .build(plan.name, level(plan.level));
        cfg = cfg
            .appender(appender(plan.error))
            .appender(appender(plan.warn))
            .logger(logger);
    }
    cfg.build(Root::builder().build(LevelFilter::Off)).unwrap()
}
fn describe(d: Destination) -> String {
    match d {
        Destination::Console => "-".into(),
        Destination::RollingFile {
            path,
            overflow_pattern,
            count,
        } => format!("F:{path}:{overflow_pattern}:{count}"),
    }
}
fn check_config(settings: &LogSettings, day: Day, live: bool) {
    let cfg = configure(settings, day, live);
    assert_eq!(cfg.root().level(), LevelFilter::Off);
    assert!(cfg.root().appenders().is_empty());
    assert_eq!(cfg.loggers().len(), 13);
    assert_eq!(cfg.appenders().len(), 26);
    for (logger, sinks) in cfg.loggers().iter().zip(cfg.appenders().chunks_exact(2)) {
        assert!(logger.additive());
        assert_eq!(logger.level(), level(settings.level));
        assert_eq!(logger.appenders(), [sinks[0].name(), sinks[1].name()]);
        assert_eq!(sinks[0].filters().len(), 1);
        assert!(sinks[1].filters().is_empty());
        let filter = &sinks[0].filters()[0];
        assert!(matches!(
            filter.filter(&Record::builder().level(Level::Error).build()),
            Response::Neutral
        ));
        assert!(matches!(
            filter.filter(&Record::builder().level(Level::Warn).build()),
            Response::Reject
        ));
    }
}

fn main() {
    std::fs::create_dir("probe").unwrap();
    std::env::set_current_dir("probe").unwrap();
    let day = || Day(from_unix_millis(1_709_164_800_000).unwrap().date());
    let variants = |text: &str| [None, Some(String::new()), Some(text.to_owned())];
    for (l, severity) in [
        LogLevel::Error,
        LogLevel::Warn,
        LogLevel::Info,
        LogLevel::Debug,
    ]
    .into_iter()
    .enumerate()
    {
        for live in [false, true] {
            for stdout in [false, true] {
                for (d, dir) in variants("custom").into_iter().enumerate() {
                    for (w, warn) in variants("out").into_iter().enumerate() {
                        for (e, err) in variants("err").into_iter().enumerate() {
                            if live && (e != 0 || w != 0) {
                                continue;
                            }
                            let settings = LogSettings {
                                level: severity,
                                log_to_stdout: stdout,
                                custom_dir: dir.clone(),
                                stdout_fln: warn.clone(),
                                err_fln: err,
                                n_overflow_files: 7,
                                throttle: false,
                            };
                            for plan in loggers(&settings, "root", day(), live) {
                                println!(
                                    "{l}{}{}{d}{w}{e}|{}|{}|{}|{}|{}|{}|{:?}|{:?}",
                                    live as u8,
                                    stdout as u8,
                                    plan.name,
                                    level(plan.level) as usize,
                                    plan.warn.name,
                                    describe(plan.warn.destination),
                                    plan.error.name,
                                    describe(plan.error.destination),
                                    plan.warn.threshold,
                                    plan.error.threshold
                                );
                            }
                            if d == 0 && w == 0 && e == 0 && !stdout {
                                check_config(&settings, day(), live);
                            }
                        }
                    }
                }
            }
        }
    }
}
