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
pub struct Payload(#[allow(dead_code)] u64);

pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Payload>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Error {
    Unseen0,
    NotChildren,
    NoSlot,
    ChildCount,
}

pub type Status = Result<(), Error>;

pub trait Visit {
    fn visit(&self, out: &mut Node) -> Status;
    fn children(&self) -> Node;
}

unsafe extern "Rust" {
    safe fn seen(item: u64);
    safe fn make_leaf() -> Node;
}

/// Stand-in for the u64 leaf. The real constructor is out of sight of the
/// caller's optimizer, so the stand-in has no body here either.
impl Visit for u64 {
    #[inline(never)]
    fn visit(&self, _: &mut Node) -> Status {
        seen(*self);
        Ok(())
    }
    #[inline(never)]
    fn children(&self) -> Node {
        make_leaf()
    }
}

/// A leaf whose constructor the caller's optimizer can see through. LLVM then
/// knows that the result slot does not escape and emits tail calls.
#[repr(transparent)]
pub struct Word(u64);

impl Visit for Word {
    #[inline(never)]
    fn visit(&self, _: &mut Node) -> Status {
        seen(self.0);
        Ok(())
    }
    #[inline(never)]
    fn children(&self) -> Node {
        let mut slots = Vec::with_capacity(self.0 as usize);
        slots.push(None);
        Node::Children(slots)
    }
}

/// As `Word`, with a constructor that takes no receiver.
#[repr(transparent)]
pub struct BlankWord(u64);

impl Visit for BlankWord {
    #[inline(never)]
    fn visit(&self, _: &mut Node) -> Status {
        seen(!self.0);
        Ok(())
    }
    #[inline]
    fn children(&self) -> Node {
        blank()
    }
}

#[inline(never)]
pub fn blank() -> Node {
    Node::Children(vec![[0u8; 24]; 5].into_iter().map(|_| None).collect())
}
