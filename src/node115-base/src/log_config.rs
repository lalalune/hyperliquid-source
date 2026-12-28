//! Per-crate logger and appender selection in node #115 at 0x15a3b90.
//! The caller supplies the resolved environment and handles actual I/O.

use crate::liner_date::Day;
use crate::log_path::stream_path;
use crate::log_settings::{Crate, LogLevel, LogSettings};

/// Both appender constructors receive the same 48-byte pattern.
pub const PATTERN: &str = "{d(%Y-%m-%d %H:%M:%S.%f)} {l} {f}:{L} >>> {m}{n}";
pub const ROLL_LIMIT: u64 = 200 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Destination {
    Console,
    RollingFile {
        path: String,
        overflow_pattern: String,
        count: u32,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Appender {
    pub name: String,
    pub destination: Destination,
    pub threshold: Option<LogLevel>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Logger {
    pub name: &'static str,
    pub level: LogLevel,
    pub error: Appender,
    pub warn: Appender,
}

impl Crate {
    /// Both the logger and the appender name suffix use this spelling.
    pub const fn log_name(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::PeriBase => "peri_base",
            Self::Infra => "infra",
            Self::Live => "live",
            Self::Nexus => "nexus",
            Self::Trade => "trade",
            Self::Nn => "nn",
            Self::L1 => "l1",
            Self::Node => "node",
            Self::Peripheral => "peripheral",
            Self::NetUtils => "net_utils",
            Self::Db => "db",
            Self::EvmRpc => "evm_rpc",
        }
    }
}

/// Build all thirteen loggers in target order. The warn appender has no
/// threshold of its own and also receives error records.
///
/// # Panics
///
/// Live mode rejects either explicit filename, even an empty one. The
/// assertion precedes the custom directory and console decisions.
pub fn loggers(
    settings: &LogSettings,
    cham_dir: &str,
    day: Day,
    is_live: bool,
) -> [Logger; Crate::ALL.len()] {
    Crate::ALL.map(|module| {
        let group = if module == Crate::Trade {
            "trade"
        } else {
            "infra"
        };
        let destination = |file: &Option<String>, level, default_path| {
            let path = if let Some(file) = file {
                assert!(!is_live);
                Some(file.clone())
            } else {
                let fallback = (is_live && !settings.log_to_stdout).then_some(default_path);
                stream_path(settings.custom_dir.as_ref(), fallback, &level, &day)
            };
            match path {
                None => Destination::Console,
                Some(path) => Destination::RollingFile {
                    overflow_pattern: format!("{path}_overflow{{}}"),
                    path,
                    count: settings.n_overflow_files,
                },
            }
        };
        // Both defaults are formatted before the filename tests. The
        // warning stream is selected first, then the error stream.
        let warn = format!("{cham_dir}/data/log/{group}/warn/{day}");
        let error = format!("{cham_dir}/data/log/{group}/error/{day}");
        let warn = destination(&settings.stdout_fln, LogLevel::Warn, warn);
        let error = destination(&settings.err_fln, LogLevel::Error, error);
        let name = module.log_name();
        Logger {
            name,
            level: settings.level,
            error: Appender {
                name: format!("err_appender_{name}"),
                destination: error,
                threshold: Some(LogLevel::Error),
            },
            warn: Appender {
                name: format!("warn_appender_{name}"),
                destination: warn,
                threshold: None,
            },
        }
    })
}
