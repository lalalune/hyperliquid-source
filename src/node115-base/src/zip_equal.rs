/// Pair owned rows in input order. Both #115 instances at 0x26a1e90 and
/// 0x4e44ef0 check lengths before transferring either allocation to Zip.
///
/// # Panics
///
/// Panics when the vectors differ in length (base/src/u.rs:104).
pub fn zip_equal<T, U>(left: Vec<T>, right: Vec<U>) -> Vec<(T, U)> {
    assert_eq!(left.len(), right.len());
    left.into_iter().zip(right).collect()
}
