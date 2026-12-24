//! Switching the log state on.
use crate::lazy_mutex::LazyMutex;
use crate::limited::LimitedDisplay;
use crate::occurrences::{occurrence, Site};
use std::sync::LazyLock;
use std::time::Instant;

pub static LOG_STATE: LazyMutex = LazyMutex::new("log_state");
static MODE: LazyLock<(u8, bool)> = LazyLock::new(|| (2, std::env::args().count() > 1));

pub struct LogOptions {
    pub dir: Option<String>,
    pub name: Option<String>,
    pub suffix: Option<String>,
    pub period: u32,
    pub a: bool,
    pub b: bool,
    pub c: bool,
    pub d: bool,
}

impl Default for LogOptions {
    fn default() -> Self {
        LogOptions { dir: None, name: None, suffix: None, period: 10, a: MODE.0 == 2, b: false, c: true, d: false }
    }
}

struct Job {
    dir: Option<String>,
    name: Option<String>,
    suffix: Option<String>,
    period: u32,
    a: bool,
    b: bool,
    c: bool,
    d: bool,
}

#[inline(never)]
fn start(job: Job) {
    std::hint::black_box(job);
}

#[inline(never)]
pub fn enable_log(options: Option<LogOptions>) {
    let options = options.unwrap_or_default();
    if LOG_STATE.run(move |state| {
        std::hint::black_box(&*state);
        start(Job { dir: options.dir, name: options.name, suffix: options.suffix, period: options.period, a: options.a, b: options.b, c: options.c, d: options.d });
    }) {
        let site = Site { fln: file!(), line: 49 };
        if let Some(n) = occurrence(site, Instant::now()) {
            eprintln!("[error] {} n_occurrences={n}", LimitedDisplay(format_args!("enable_log not applied")));
        }
    }
}
