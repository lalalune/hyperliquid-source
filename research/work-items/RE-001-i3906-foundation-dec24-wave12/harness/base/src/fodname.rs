//! A file or directory and its age in seconds. Names are inferred.
use crate::{file_age::file_age, fu};

/// A file, or a directory with everything below it.
pub enum Fod {
    File(String),
    Dir(String),
}














impl Fod {
    /// A directory is as old as its most recently changed entry, or as itself if no entry has an age.
    pub fn age(&self) -> anyhow::Result<f64> {
        match self {
            Fod::File(path) => file_age(path),
            Fod::Dir(path) => {
                let found_files = fu::find(path);
                let newest = found_files.iter().filter_map(|f| file_age(f).ok().map(Secs)).min().map(|x| x.0);
                match newest {
                    Some(age) => Ok(age),
                    None => file_age(path),
                }
            }
        }
    }
}

/// Ages in total order.
#[derive(Clone, Copy)]
struct Secs(f64);
impl PartialEq for Secs { fn eq(&self, o: &Self) -> bool { self.cmp(o).is_eq() } }
impl Eq for Secs {}
impl PartialOrd for Secs { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for Secs {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.0.partial_cmp(&o.0).unwrap_or_else(|| self.0.total_cmp(&o.0)) }
}
