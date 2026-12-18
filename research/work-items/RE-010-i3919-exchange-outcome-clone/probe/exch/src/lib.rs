//! MIT. Static #115 copy of an outcome name and description.
extern crate base;

#[derive(Clone)]
pub struct Text(pub String);
#[derive(Clone)]
pub struct Pair(pub Text, pub Text);

#[inline(never)]
fn duplicate(pair: &Pair) -> Pair {
    pair.clone()
}

#[unsafe(no_mangle)]
pub fn copy_pair(p: &Pair) -> Pair {
    duplicate(p)
}
