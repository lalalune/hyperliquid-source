#![forbid(unsafe_code)]
#[path = "base/src/build_mode.rs"]
pub mod build_mode;
pub mod fu;
#[path = "base/src/listing.rs"]
pub mod listing;

// A second caller keeps CharSearcher::next_match out of line.
pub fn indexes(s: &str, sep: char) -> Vec<usize> {
    s.match_indices(sep).map(|(i, _)| i).collect()
}
