use base::{
    dirs::DIRS,
    liner::{Day, Liner},
    warn,
};
use chrono::Utc;

/// Writes one line per height to `dir/<date>/<first height of the file>`. Wave 24 has the writing method.
#[allow(dead_code)]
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

impl HeightLiner {
    #[inline(never)]
    pub fn new(run: &str, name: &str, start: u64, keep_old_files: bool) -> Self {
        let dir = format!("{}/data/{name}/{run}", DIRS.root);
        warn!("writing {name} data to {dir}");
        Self {
            liner: Some(Liner::new(path(&dir, start))),
            dir,
            start,
            keep_old_files,
        }
    }
}
