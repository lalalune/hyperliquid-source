#![crate_type = "rlib"]

/// The payload only decides whether rustc inlines the drop of an empty slot.
#[cfg(not(small_payload))]
#[derive(Default)]
pub struct Payload {
    pub parts: Vec<[u64; 4]>,
    _words: [[u64; 20]; 10],
}
#[cfg(small_payload)]
#[derive(Default)]
pub struct Payload(u64);

pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Payload>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Error {
    Unseen0,
    NotChildren,
    Unseen2,
    ChildCount,
}

pub type Status = Result<(), Error>;

pub trait Visit {
    fn visit(&self, out: &mut Node) -> Status;
    fn children(&self) -> Node;
}

impl Payload {
    #[cfg(not(small_payload))]
    fn push(&mut self, item: u64) {
        self.parts.push([item; 4]);
    }
    #[cfg(small_payload)]
    fn push(&mut self, item: u64) {
        self.0 ^= item;
    }
}

/// Instantiates the growth path that rustc shares with downstream crates.
pub fn push<'a>(list: &mut Vec<&'a dyn Visit>, item: &'a dyn Visit) {
    list.push(item)
}

/// Stand-in for the u64 leaf. Only its home in an upstream crate matters.
impl Visit for u64 {
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> Status {
        let Node::Leaf(payload) = out else { return Err(Error::Unseen0) };
        payload.push(*self);
        Ok(())
    }
    #[inline(never)]
    fn children(&self) -> Node {
        Node::Leaf(Box::default())
    }
}
