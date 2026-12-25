//! Process entries.
use crate::build_mode::{binary_path, BuildType};
use crate::calendar_hour::calendar_hour;
use crate::liner_date::Day;
use crate::number::seconds;
use crate::script::Timer;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta, Utc};
use global_constants::STATIC_CONFIG;
use std::fs::OpenOptions;
use std::process::{Child, Command};

pub enum Place {
    File(String),
    Directory(String),
}

pub struct Watched {
    pub place: Place,
    pub max_age_secs: f64,
}

pub fn watched(_day: NaiveDate, _hour: u8) -> Vec<Watched> {
    vec![Watched { place: Place::File("/tmp/zip_and_upload_ren".to_owned()), max_age_secs: 1800.0 }].into_iter().map(|w| w).collect()
}

pub struct Entry {
    pub name: String,
    pub args: Vec<String>,
    pub hook: Box<dyn Fn(NaiveDate, u8) -> Vec<Watched> + Send>,
    pub delay: f64,
    pub max_delay: f64,
    pub enabled: bool,
    pub started: NaiveDateTime,
    pub child: Option<Child>,
    pub restarts: u64,
    pub stopped: bool,
    pub timer: Timer,
}

#[inline(never)]
pub fn prepare(name: &str, arg: Option<String>, build: BuildType, extra: Option<Vec<String>>) -> Entry {
    let args = format!("{} zip-and-upload", arg.unwrap_or_default());
    Entry::new(name, &args, build, watched, extra)
}

impl Entry {
    #[inline]
    fn new(name: &str, args: &str, build: BuildType, hook: impl Fn(NaiveDate, u8) -> Vec<Watched> + Send + 'static, extra: Option<Vec<String>>) -> Self {
        let (path, scripted) = binary_path(name, build);
        let timer = Timer::new(&format!("Ren.rs {path} {args}"));
        let mut argv: Vec<String> = args.trim().split(' ').map(|s| s.to_string()).collect();
        if scripted {
            argv.insert(0, "--running-from-script".to_string());
            if let Some(extra) = extra {
                for arg in extra {
                    argv.insert(0, arg);
                }
            }
        }
        Entry { name: path, hook: Box::new(hook), args: argv, delay: 1_000_000.0, max_delay: 1_000_000.0, enabled: true, started: utc_now(), child: None, restarts: 0, stopped: false, timer }
    }
}

/// Which directory a log belongs to (0x153d770).
#[derive(Clone, Copy)]
pub enum Area {
    Infra,
    Trade,
}

impl std::fmt::Display for Area {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Area::Infra => write!(f, "infra"),
            Area::Trade => write!(f, "trade"),
        }

    }
}

/// Why an entry is started.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Start {
    First,
    Stopped,
    Stale,
    Changed,
}

#[inline]
fn utc_now() -> NaiveDateTime {
    Utc::now().naive_utc()
}

#[inline]
fn error_log(area: Area, day: Day) -> String {
    format!("{}/data/log/{}/error/{}", STATIC_CONFIG.cham_dir, area, day)
}

fn span(d: TimeDelta) -> f64 {
    d.num_seconds() as f64 + f64::from(d.subsec_nanos()) / 1_000_000_000.0
}

/// Seconds until the next midnight, UTC.
#[inline]
fn until_midnight() -> f64 {
    let midnight = (Utc::now().date_naive() + TimeDelta::days(1)).and_hms_opt(0, 0, 0).unwrap().and_utc();
    let left = midnight.signed_duration_since(Utc::now());
    let left = span(left).max(0.0);
    let left = if left.is_finite() { left } else { 0.0 };
    left
}


#[inline]
fn note() {
    let _ = crate::arguments::cached_arguments();
}



















































































impl Entry {
    #[inline(never)]
    pub fn start(&mut self, why: Start) {
        if let Some(child) = &mut self.child {
            child
                .kill()
                .unwrap_or_else(|e| {
                    panic!("{:?}: {}", child, e)
                });
            note();
            let _ = child.wait();
        }
        let now = utc_now();
        if now.date() != self.started.date() {
            self.restarts = 0;
        }
        self.started = now;
        let left = until_midnight();
        note();
        if self.enabled && self.max_delay > left {
            self.delay = seconds(left + 0.1);
            note();
        } else {
            self.delay = self.max_delay;
        }
        let err_fln = error_log(Area::Infra, Day(Utc::now().date_naive()));
        crate::fu::ensure_dirs(&err_fln).unwrap();
        let file = OpenOptions::new()

            .append(true)
            .create(true)
            .open(&err_fln)
            .expect("ren restart file error");
        let name = &self.name;
        let args = &self.args;
        // Both arms run the hook; the node prepares a message in each of them that is not used.
        if matches!(why, Start::Stopped | Start::Stale) {
            note();
            (self.hook)(now.date(), calendar_hour(&now));
        } else {
            note();
            (self.hook)(now.date(), calendar_hour(&now));
        }












        let child = Command::new(&self.name)
            .args(&self.args)
            .stderr(file)
            .spawn()
            .unwrap_or_else(|e| {
                    panic!("{}, {:?}: {}", name, args, e)
            });
        self.child = Some(child);
        match why {
            Start::Stopped | Start::Stale => self.restarts = self.restarts.saturating_add(1),
            _ => {}
        }
    }
}

#[inline(never)]
pub fn dispatch(entries: &mut Vec<Entry>) {
    let hour = calendar_hour(&Utc::now().naive_utc());
    for e in entries {
        e.start(if e.stopped { Start::Stopped } else { Start::First });
        (e.hook)(Utc::now().date_naive(), hour);
    }
}

#[inline(never)]
pub fn keep(e: Entry) {
    drop(e)
}

#[inline(never)]
pub fn keep2(e: Entry, f: Entry) {
    drop(f);
    drop(e)
}
