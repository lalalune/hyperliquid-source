// Independent scalar projection. Counts name stack slots, not recovered types.
fn route(mode: u8, at_10: u64, at_110: u64, predicate: bool) -> u8 {
    if matches!(mode, 1 | 2 | 16 | 18) { return 0; }
    if at_10 == 0 && at_110 <= 6 { return 1; }
    if !predicate { return 2; }
    3
}
fn main() {
    use std::io::Write;
    let mut result = Vec::new();
    for mode in 0..=255 {
        for a in [0, 1, 6, 7, u64::MAX] {
            for b in [0, 1, 6, 7, u64::MAX] {
                for predicate in [false, true] { result.push(route(mode, a, b, predicate)); }
            }
        }
    }
    std::io::stdout().write_all(&result).unwrap();
}
