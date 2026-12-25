//! Static-only ABCI root layout probe. Retain the four nested dispatch tables.
#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static SYSTEM: std::alloc::System = std::alloc::System;

// The leaf payload is opaque. Its drop cost affects runner inlining.
// See RE-002-node115-elf-root-groups for the slot and error model.
struct Payload {
    _space: [u64; 200],
    _rows: Vec<[u64; 4]>,
}
enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Payload>),
}

#[repr(u8)]
enum Error {
    WrongKind = 1,
    WrongCount = 3,
    Opaque = 2,
    Other = 0,
}
type Status = Result<(), Error>;

trait Visit {
    #[cfg(reversed)]
    fn children(&self) -> Node;
    fn visit(&self, out: &mut Node) -> Status;
    #[cfg(not(reversed))]
    fn children(&self) -> Node;
}

#[inline(never)]
fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Status {
    let Node::Children(slots) = out else {
        return Err(Error::WrongKind);
    };
    let slots: &mut [Option<Node>; N] = slots
        .as_mut_slice()
        .try_into()
        .map_err(|_| Error::WrongCount)?;
    for (part, slot) in parts.into_iter().zip(slots) {
        for item in part {
            item.visit(slot.get_or_insert_with(|| item.children()))?;
        }
    }
    Ok(())
}

struct Word(u64);
struct Count(u64);
struct Clock([u32; 3]);

macro_rules! leaf {
    ($ty:ty) => {
        impl Visit for $ty {
            fn visit(&self, out: &mut Node) -> Status {
                black_box((&self.0, out));
                Err(Error::Opaque)
            }
            fn children(&self) -> Node {
                Node::Children(Vec::new())
            }
        }
    };
}
leaf!(Word);
leaf!(Count);
leaf!(Clock);

#[repr(C)]
struct Timed(Count, Clock);
#[repr(C)]
struct Five([Word; 5]);
#[repr(C)]
struct Activity {
    times: [Timed; 2],
    words: [Word; 4],
    groups: [Five; 3],
}
#[repr(C)]
struct Ctr {
    activity: Activity,
    prefix: [Word; 6],
    last: Word,
}

macro_rules! branch {
    ($ty:ty, $n:literal, $s:ident, $($field:expr),+) => {
        impl Visit for $ty {
            #[inline(never)]
            fn visit(&$s, out: &mut Node) -> Status {
                group::<$n>(out, [$(&[&$field]),+])
            }
            #[inline(never)]
            fn children(&self) -> Node {
                let mut slots = Vec::with_capacity($n);
                for _ in 0..$n {
                    slots.push(None);
                }
                Node::Children(slots)
            }
        }
    };
}
branch!(Timed, 2, self, self.0, self.1);
branch!(
    Five, 5, self, self.0[0], self.0[1], self.0[2], self.0[3], self.0[4]
);
branch!(
    Activity,
    9,
    self,
    self.words[0],
    self.words[1],
    self.words[2],
    self.words[3],
    self.groups[0],
    self.groups[1],
    self.groups[2],
    self.times[0],
    self.times[1]
);
branch!(
    Ctr,
    8,
    self,
    self.prefix[0],
    self.prefix[1],
    self.prefix[2],
    self.prefix[3],
    self.prefix[4],
    self.prefix[5],
    self.activity,
    self.last
);

#[inline(never)]
fn root(value: &Ctr) -> &dyn Visit {
    value
}

fn main() {
    black_box(root as fn(&Ctr) -> &dyn Visit);
}
