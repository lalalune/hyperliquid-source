//! Decode supplied process results for the #115 directory age path.
//! No process is launched here.
use std::{collections::BTreeSet, io, process::Output};

/// Decode the result at 0x1536720. Only successful stdout is decoded.
/// Whitespace is trimmed from the entire buffer before splitting.
///
/// # Errors
/// The process could not start, exited unsuccessfully, or emitted invalid UTF-8.
pub fn output_text(command: String, output: io::Result<Output>) -> anyhow::Result<String> {
    let output = output.map_err(|error| anyhow::anyhow!("output error {command}: {error}"))?;
    if !output.status.success() {
        anyhow::bail!(
            "Shell::output() failed. cmd: \"{command}\". output: \"{:?}\"",
            &output
        );
    }
    Ok(std::str::from_utf8(&output.stdout)?.trim().to_string())
}

/// Collect regular files for the age reduction. The listing branch at
/// 0x1501f40 treats failure as an empty set, triggering directory fallback.
#[must_use]
pub fn regular_files(output: anyhow::Result<String>) -> BTreeSet<String> {
    let Ok(text) = output else {
        return BTreeSet::new();
    };
    text.split('\n')
        .filter(is_file())
        .map(str::to_owned)
        .collect()
}

// 0x150bd10 takes a borrowed split item. Like the second directory probe,
// a metadata failure forces the argument cache before discarding the error.
pub(crate) fn is_file() -> impl FnMut(&&str) -> bool {
    #[inline(never)]
    |line| match std::fs::metadata(line) {
        Ok(metadata) => metadata.is_file(),
        Err(_error) => {
            let _ = crate::build_mode::cached_arguments();
            false
        }
    }
}

#[path = "numeric_paths.rs"]
mod numeric_paths;
pub use numeric_paths::numeric_paths;
