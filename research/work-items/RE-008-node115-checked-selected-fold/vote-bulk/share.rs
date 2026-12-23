// MIT. Compile-only callers to share the tree balancing code.
use std::collections::BTreeSet;
type Keys = BTreeSet<[u8; 20]>;
pub fn merge_keys(a: &mut Keys, b: &mut Keys) {
    a.append(b)
}
pub fn split_keys(a: &mut Keys, k: &[u8; 20]) -> Keys {
    a.split_off(k)
}
