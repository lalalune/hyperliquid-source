//! Independent, compiler-only analogue for two wrappers and two marker tables.
#![allow(dead_code)]
mod groups {
    include!("groups.rs");

    // A local sink for the stand-alone link only. The object-only trial
    // instead imports marker allocation, as in the observed shim.
    #[cfg(test)]
    #[inline(never)]
    pub fn new_marker() -> Node {
        Node::Leaf(Box::new(Payload { _words: [0; 200], _nodes: Vec::new() }))
    }
}
#[cfg(test)]
use groups::new_marker;
use groups::{Error, Node, Visit, group};

type Status = Result<(), Error>;
#[repr(transparent)]
pub struct Word(pub u64);

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn word_out(v: &Word, buf: &mut Node) -> Status;
    safe fn new_word() -> Node;
    safe fn new_marker() -> Node;
}

#[cfg(test)]
#[inline(never)]
fn word_out(v: &Word, buf: &mut Node) -> Status {
    let Node::Children(items) = buf else { return Err(Error::NotChildren) };
    if v.0 != 0 { items.push(None); }
    Ok(())
}
#[cfg(test)]
#[inline(never)]
fn new_word() -> Node { Node::Children(Vec::new()) }

impl Visit for Word {
    fn visit(&self, buf: &mut Node) -> Status { word_out(self, buf) }
    fn children(&self) -> Node { new_word() }
}

pub struct Marker<const I: u8>;
impl<const I: u8> Visit for Marker<I> {
    fn visit(&self, buf: &mut Node) -> Status {
        if matches!(buf, Node::Leaf(_)) { Ok(()) } else { Err(Error::Unseen0) }
    }
    fn children(&self) -> Node { new_marker() }
}

#[repr(C)]
pub struct Quantity<const I: u8> {
    amount: Word,
    kind: Marker<I>,
}

pub trait CheckpointRecord {
    fn visit(&self, buf: &mut Node) -> Status;
    fn init(&self) -> Node;
}

impl<const I: u8> CheckpointRecord for Quantity<I> {
    #[inline(never)]
    fn visit(&self, buf: &mut Node) -> Status {
        group(buf, [&[&self.amount], &[&self.kind]])
    }
    #[inline(never)]
    fn init(&self) -> Node { Node::Children(vec![None, None]) }
}

#[cfg(not(swap))]
type Dynamic = Quantity<1>;
#[cfg(not(swap))]
type Static = Quantity<2>;
#[cfg(swap)]
type Dynamic = Quantity<2>;
#[cfg(swap)]
type Static = Quantity<1>;

#[unsafe(no_mangle)]
pub fn dynamic(v: &Dynamic) -> &dyn CheckpointRecord { v }

#[unsafe(no_mangle)]
pub fn direct(v: &Static, buf: &mut Node) -> Status {
    let mut node = v.init();
    v.visit(&mut node)?;
    *buf = node;
    Ok(())
}

fn main() {
    #[cfg(sibling)]
    std::hint::black_box(inspect as *const ());
    std::hint::black_box(Static::init as *const ());
    std::hint::black_box([dynamic as *const (), direct as *const (), group::<2> as *const ()]);
}

// Ordinary direct serialization of a quantity. LLVM may devirtualize
// these trait object calls and remove table references on this path.
#[inline(never)]
pub fn inspect(value: &Word, buf: &mut Node) -> Status {
    #[cfg(not(other))]
    let sample = Quantity::<1> { amount: Word(value.0), kind: Marker };
    #[cfg(other)]
    let sample = Quantity::<2> { amount: Word(value.0), kind: Marker };
    let word: &dyn Visit = &sample.amount;
    let marker: &dyn Visit = &sample.kind;
    word.visit(buf)?;
    marker.visit(buf)
}
