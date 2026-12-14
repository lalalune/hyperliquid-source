//! Owned rows in the #115 checkpoint filter at 0x3d5dca0..0x3d5dfb0.

/// The native iterator advances 32 bytes and reads the height at offset 24.
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvmCheckpointEntry {
    pub dir: String,
    pub height: u64,
}

pub(super) fn in_window(height: u64, min: u64, upper: u64, max: u64) -> bool {
    height < upper && height >= min && height <= max
}

pub(super) fn candidates<'a>(
    entries: Vec<EvmCheckpointEntry>,
    min: &'a u64,
    upper: &'a u64,
    max: &'a u64,
    is_file: impl Fn(&str) -> bool + 'a,
    mut on_straggler: impl FnMut(&EvmCheckpointEntry) + 'a,
) -> impl Iterator<Item = EvmCheckpointEntry> + 'a {
    entries.into_iter().filter(move |row| {
        // The true edge at 0x3d5ddac goes to the output copy at 0x3d5dd00
        // after releasing the temporary marker string. No height is read.
        if is_file(&std::fmt::format(format_args!(
            "{}/MARKED_FOR_DELETION",
            row.dir.as_str()
        ))) {
            return true;
        }
        if row.height < *min {
            on_straggler(row);
        }
        in_window(row.height, *min, *upper, *max)
    })
}

/// Select checkpoint candidates in input order, reporting each unmarked
/// straggler once. A regular deletion marker bypasses all height limits.
/// This stage only checks the filesystem and never removes a checkpoint.
pub fn select_evm_checkpoint_entries(
    entries: Vec<EvmCheckpointEntry>,
    min_expected: u64,
    upper_exclusive: u64,
    max_inclusive: u64,
    on_straggler: impl FnMut(&EvmCheckpointEntry),
) -> Vec<EvmCheckpointEntry> {
    candidates(
        entries,
        &min_expected,
        &upper_exclusive,
        &max_inclusive,
        |path| std::path::Path::new(path).is_file(),
        on_straggler,
    )
    .collect()
}
