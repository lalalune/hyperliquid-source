//! Process entries.
use crate::build_mode::{binary_path, BuildType};
use crate::script::Timer;
use chrono::{DateTime, Utc};
use std::process::Child;

pub enum Watched {
    File { path: String, max_age_secs: f64 },
    Directory { path: String, max_age_secs: f64 },
}

pub fn watched() -> Vec<Watched> {
    vec![Watched::File { path: "/tmp/zip_and_upload_ren".to_owned(), max_age_secs: 1800.0 }].into_iter().map(|w| w).collect()
}

pub struct Entry {
    pub name: String,
    pub args: Vec<String>,
    pub hook: Box<dyn Fn() -> Vec<Watched> + Send>,
    pub delay: f64,
    pub max_delay: f64,
    pub enabled: bool,
    pub started: DateTime<Utc>,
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
    fn new(name: &str, args: &str, build: BuildType, hook: impl Fn() -> Vec<Watched> + Send + 'static, extra: Option<Vec<String>>) -> Self {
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
        Entry { name: path, hook: Box::new(hook), args: argv, delay: 1_000_000.0, max_delay: 1_000_000.0, enabled: true, started: Utc::now(), child: None, restarts: 0, stopped: false, timer }
    }
}

#[inline(never)]
pub fn dispatch(entries: Vec<Entry>) -> usize {
    entries.iter().map(|e| e.args.len() + (e.hook)().len()).sum()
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
