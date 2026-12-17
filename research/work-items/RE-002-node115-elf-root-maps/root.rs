#![crate_type = "rlib"]

pub enum Node {
    Children(Vec<Node>),
    Leaf,
    Empty,
}

pub trait Visit {
    fn visit(&self, out: &mut Node) -> u8;
    fn children(&self) -> Node;
}

/// Instantiates the growth path that rustc shares with downstream crates.
pub fn push<'a>(list: &mut Vec<&'a dyn Visit>, item: &'a dyn Visit) {
    list.push(item)
}
