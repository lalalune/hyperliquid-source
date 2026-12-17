use votes::history::{Heights,collect_keys};

#[unsafe(no_mangle)]
pub fn height_prefix(rows: std::iter::Take<Heights<'_>>) -> Vec<&u64> {
    collect_keys(rows)
}
