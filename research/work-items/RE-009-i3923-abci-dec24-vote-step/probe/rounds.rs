//! What the raw signature trackers share.
/// The round and digest of each ready row, for any tracker.
pub fn names<R, A, B, D>(ready: Vec<(R, (A, B, D))>) -> Vec<(R, D)> {
    ready.into_iter().map(|(round, (_, _, digest))| (round, digest)).collect()
}
