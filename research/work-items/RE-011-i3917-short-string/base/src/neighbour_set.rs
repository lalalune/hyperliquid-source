//! Not from the node: other users of the string hash and of `Vec::reserve`.
use std::collections::HashSet;

pub fn go(n: usize) -> usize {
    let names: HashSet<String> = (0..n).map(|i| i.to_string()).collect();
    names.contains("abc") as usize
}
