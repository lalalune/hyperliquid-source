use roots::{Prepared, is_dir};
use std::collections::BTreeSet;

fn try_find(path: &str) -> anyhow::Result<BTreeSet<String>> {
    if !is_dir(path) {
        return Ok(BTreeSet::new());
    }
    let files = Prepared::new(shlex::try_join(
        ["find", path]
            .iter()
            .copied()
            .filter(|word| !word.trim().is_empty()),
    ))?
    .output()?
    .split('\n')
    .filter(|line| match std::fs::metadata(line) {
        Ok(metadata) => metadata.is_file(),
        Err(_error) => {
            let _ = crate::build_mode::cached_arguments();
            false
        }
    })
    .map(str::to_owned)
    .collect();
    Ok(files)
}

#[track_caller]
pub fn find(path: &str) -> BTreeSet<String> {
    try_find(path).unwrap_or_default()
}

// Keeping a boxed error's destructor addressable also retains its pointer ABI
// on the metadata failure path. This function is only a compiler probe.
pub fn boxed_io(error: std::io::Error) -> Box<dyn std::error::Error> {
    Box::new(error)
}
