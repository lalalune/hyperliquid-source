use base::{
    fu,
    liner::{Day, Liner},
};
use chrono::{DateTime, Utc};
use std::fmt::Debug;

const FILE_HEIGHTS: u64 = 10_000;

/// Writes one line per height to `dir/<date>/<first height of the file>`.
pub struct HeightLiner {
    dir: String,
    liner: Option<Liner>,
    /// First height of the current file.
    start: u64,
    keep_old_files: bool,
}

fn path(dir: &str, start: u64) -> String {
    let day = Day(Utc::now().date_naive());
    format!("{dir}/{day}/{start}")
}

fn remove_files(paths: Vec<String>) {
    for path in paths {
        fu::remove_file(&path).ok();
    }
}

/// Stand-in for the line writer at 0x50e2f80.
#[inline(never)]
fn put<T: Debug>(liner: &mut Liner, now: &DateTime<Utc>, item: &T) {
    liner.line(format!("{now:?}{item:?}").as_bytes())
}

impl HeightLiner {
    #[inline(never)]
    pub fn log(&mut self, height: u64, item: &Vec<u64>) {
        if let Some(liner) = &mut self.liner {
            let start = height.saturating_sub(1) / FILE_HEIGHTS * FILE_HEIGHTS;
            if start > self.start {
                let path = path(&self.dir, start);
                self.start = start;
                if !self.keep_old_files {
                    let dir = fu::parent_dir(&path);
                    if fu::is_dir(dir) {
                        match fu::ls_files(dir) {
                            Ok(files) => {
                                let mut paths = fu::numeric_paths(files, dir, None);
                                paths.pop();
                                remove_files(paths);
                            }
                            Err(err) => drop(err),
                        }
                    }
                }
                *liner = Liner::new(path);
            }
            put(liner, &Utc::now(), item);
            liner.flush();
        }
    }
}

/// More users of the drop of a liner and of an I/O error, so that both stay out of line.
#[inline(never)]
pub fn renew(liner: &mut Liner, path: &str) {
    *liner = Liner::new(path.to_string());
    for name in ["a", "b"] {
        if let Err(err) = std::fs::remove_file(name) {
            drop(err);
        }
    }
}

#[inline(never)]
pub fn once(path: &str) {
    let mut liner = Liner::new(path.to_string());
    liner.flush();
    crate::opaque(path.as_ptr());
}
