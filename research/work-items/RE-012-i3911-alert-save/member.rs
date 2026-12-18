// Keep additional integer formatting paths reachable in the model crate.
// The control uses a single integer in the same three operations.
#[inline(never)]
pub fn numbers(v: &Vec<(u64, u64)>) -> (Vec<u8>, String, Vec<u8>) {
    (
        serde_json::to_vec(v).unwrap(),
        serde_json::to_string(v).unwrap(),
        serde_json::to_vec_pretty(v).unwrap(),
    )
}
