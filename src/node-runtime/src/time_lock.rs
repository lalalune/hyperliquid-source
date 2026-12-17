//! The two time-lock alerters inside node #115 (0x5a69e60).
use std::{collections::BTreeSet, fmt, fs, io, path::Path};

use node115_base::{
    daily_liner::is_file,
    file_read::{Document, read_document, read_file_to_string},
    limited_display::LimitedDisplay,
    listing::numeric_paths,
};

use crate::{Chain, PUBLISHER_VISOR_TIME_LOCK_DIR, VISOR_STAGING_NOT_READY, VISOR_TIME_LOCK_DIR};
mod monitor;
pub use monitor::{TimeLockIo, VerifiedCandidate, VisorTimeLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisorKind {
    HlVisor,
    PublisherVisor,
}

impl fmt::Display for VisorKind {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HlVisor => f.pad("hl-visor"),
            Self::PublisherVisor => f.pad("publisher-visor"),
        }
    }
}

impl VisorKind {
    /// The object requested at the first iteration of 0x5a35f50.
    pub fn staging_name(self) -> &'static str {
        match self {
            Self::HlVisor => VISOR_STAGING_NOT_READY,
            Self::PublisherVisor => "validator-publisher/visor_staging_NOT_READY_FOR_USE",
        }
    }

    fn directory(self, cham_dir: &str, warning: &mut impl FnMut(String)) -> String {
        let name = match self {
            Self::HlVisor => VISOR_TIME_LOCK_DIR,
            Self::PublisherVisor => PUBLISHER_VISOR_TIME_LOCK_DIR,
        };
        let dir = format!("{cham_dir}/hyperliquid_data/{name}");
        let path = Path::new(&dir);
        if !(path.exists() && path.is_dir())
            && let Err(e) = fs::create_dir_all(path)
        {
            self.warn(
                warning,
                format_args!("could not create directory {dir}: ensure_dirs {dir}: {e}"),
            );
        }
        dir
    }

    fn warn(self, warning: &mut impl FnMut(String), msg: fmt::Arguments<'_>) {
        warning(format!(
            "{} @@ [target: {:?}]",
            LimitedDisplay(msg),
            LimitedDisplay(&self)
        ));
    }
}

/// 0x15021d0 retains UTF-8 paths with a false directory flag. A failed
/// metadata lookup also produces false. Enumeration errors are skipped.
fn list(dir: &str) -> io::Result<BTreeSet<String>> {
    let mut paths = BTreeSet::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        if !path.is_dir()
            && let Ok(path) = path.into_os_string().into_string()
        {
            paths.insert(path);
        }
    }
    Ok(paths)
}

/// The provider at 0x15623e0 sorts numbers before rendering canonical
/// paths. The collector at 0x5961a30 preserves the resulting duplicates.
///
/// # Panics
/// As in the provider, the supplied directory must have no trailing slash.
pub fn time_lock_indices(dir: &str) -> io::Result<Vec<u64>> {
    let files = numeric_paths(list(dir)?, dir, Some(".json"));
    Ok(files
        .into_iter()
        .filter_map(|path| {
            let name = Path::new(&path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&path);
            name.strip_suffix(".json")?.parse::<u64>().ok()
        })
        .collect())
}

/// The last local file and the active index can advance independently.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TimeLockAlerter {
    pub last_index: u64,
    pub active_index: u64,
    pub chain: Chain,
    pub target: VisorKind,
}

impl TimeLockAlerter {
    /// The byte in the second argument of 0x5a69e60 only affects the
    /// Mainnet default. An explicit JSON boolean overrides that default.
    pub fn launch(
        cham_dir: &str,
        chain: Chain,
        startup_tag: u8,
        mut warning: impl FnMut(String),
        mut spawn: impl FnMut(String, Self),
    ) {
        let path = format!("{cham_dir}/hyperliquid_data/spawn_visor_time_lock_alerter");
        let default = chain == Chain::Mainnet && startup_tag != 2;
        let enabled = if is_file(&path)
            && let Ok(Document::Text(text)) = read_document(path)
        {
            serde_json::from_str::<bool>(&text).unwrap_or(default)
        } else {
            default
        };
        if !enabled {
            return;
        }

        for target in [VisorKind::HlVisor, VisorKind::PublisherVisor] {
            let dir = target.directory(cham_dir, &mut warning);
            let last_index = time_lock_indices(&dir)
                .map_err(|e| e.to_string())
                .and_then(|indices| {
                    indices
                        .last()
                        .copied()
                        .ok_or_else(|| "no local time lock files".to_owned())
                })
                .unwrap_or_else(|e| {
                    target.warn(
                        &mut warning,
                        format_args!("could not initialize time lock, starting at zero: {e}"),
                    );
                    0
                });
            let dir = target.directory(cham_dir, &mut warning);
            let active_index = read_file_to_string(&format!("{dir}/active"))
                .and_then(|text| Ok(text.parse::<u64>()?))
                .unwrap_or_else(|e| {
                    target.warn(
                        &mut warning,
                        format_args!("could not initialize active index, starting at zero: {e}"),
                    );
                    0
                });
            spawn(
                format!("{target} time lock alerter"),
                Self {
                    last_index,
                    active_index,
                    chain,
                    target,
                },
            );
        }
    }
}
