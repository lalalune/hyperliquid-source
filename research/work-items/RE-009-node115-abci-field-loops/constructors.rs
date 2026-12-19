#[allow(dead_code)]
#[path = "groups.rs"]
mod model;
use model::Node;

fn empty<const N: usize>() -> Node {
    let slots = (0..N).map(|_| None).collect();
    Node::Children(slots)
}

#[unsafe(no_mangle)]
pub fn ten(_: &()) -> Node {
    empty::<10>()
}

#[unsafe(no_mangle)]
pub fn fifteen(_: &()) -> Node {
    empty::<15>()
}

#[unsafe(no_mangle)]
pub fn twenty_two(_: &()) -> Node {
    empty::<22>()
}

fn main() {
    std::hint::black_box([ten as *const (), fifteen as *const (), twenty_two as *const ()]);
}
