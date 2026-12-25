//! The public interface of the scalar root writers, kept across a crate boundary.
//! Digest comes from RE-009-node115-abci-low-root-writers/digest.rs.
use root_writers::{Digest, Writer};
use std::io::Write;

pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Writer>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Error {
    NotLeaf,
    NotChildren,
    NoSlot,
    ChildCount,
}

pub type Status = Result<(), Error>;

pub trait Visit {
    fn visit(&self, out: &mut Node) -> Status;
    fn children(&self) -> Node;
}

impl Visit for u64 {
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> Status {
        let bytes = self.to_le_bytes();
        let Node::Leaf(writer) = out else {
            return Err(Error::NotLeaf);
        };
        if let Err(e) = writer.write_all(&bytes) {
            eprintln!("hash error: {e}");
        }
        Ok(())
    }
    #[inline(never)]
    fn children(&self) -> Node {
        Node::Leaf(Box::write(
            Box::new_uninit(),
            Writer::with_capacity(32768, Digest::default()),
        ))
    }
}

// Keep RawVec::grow_one upstream as in RE-002-node115-elf-root-maps/root.rs.
pub fn push<'a>(list: &mut Vec<&'a dyn Visit>, item: &'a dyn Visit) {
    list.push(item)
}
