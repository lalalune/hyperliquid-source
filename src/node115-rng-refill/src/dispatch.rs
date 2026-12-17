/// Native refill paths, identified by the tested cache bit, without assuming
/// a CPU feature naming scheme. These tags do not enable host instructions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefillPath {
    Bit15,
    Bit14,
    Bit10,
    Bit9,
    Fallback,
}

/// Select the #115 refill path from a feature cache and its miss handler.
///
/// Each probe reloads the whole cache word. On zero, only the detector's
/// return value is tested for this probe. Any publication by the detector
/// is visible through subsequent loads. Neither callback runs after a hit.
pub fn select_path(mut load: impl FnMut() -> u64, mut detect: impl FnMut() -> u64) -> RefillPath {
    use RefillPath::*;
    for (bit, path) in [(15, Bit15), (14, Bit14), (10, Bit10), (9, Bit9)] {
        let cached = load();
        let word = if cached == 0 { detect() } else { cached };
        if word & (1 << bit) != 0 {
            return path;
        }
    }
    Fallback
}
