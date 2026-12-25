//! Static comparison of the OH row. No helper is linked or executed.
//! Sink and Node follow RE-009-node115-abci-root-node-drop (MIT).
//! Vector grouping follows RE-002-node115-elf-root-lists (MIT).
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::io::{BufWriter, Write};

#[repr(C)]
pub struct Sink {
    _head: [u64; 18],
    open: u32,
    _tail: [u32; 441],
}

impl Drop for Sink {
    fn drop(&mut self) {
        if self.open != 0 {
            self.open = 0;
        }
    }
}

impl Write for Sink {
    #[inline(never)]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::hint::black_box(&self._head);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub type Payload = BufWriter<Sink>;
const _: () = assert!(std::mem::size_of::<Payload>() == 0x798);

pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Payload>),
}

#[repr(u8)]
pub enum Error {
    Leaf,
    Children,
    Missing,
    WrongCount,
}
type Status = Result<(), Error>;
type PayloadRows = Vec<[[u64; 4]; 3]>;
#[repr(C)]
pub struct Row([u64; 2], PayloadRows);
unsafe extern "Rust" {
    safe fn time_new() -> Node;
    safe fn time_visit(t: &[u64; 2], n: &mut Node) -> Status;

    safe fn visit_triple(x: &[[u64; 4]; 3], n: &mut Node) -> Status;
    safe fn visit_count(x: &u64, n: &mut Node) -> Status;

}
mod vector {
    use super::*;
    #[inline(never)]
    pub fn new_vec(_x: &PayloadRows) -> Node {
        Node::Children(vec![None, None])
    }
    #[inline(never)]
    pub fn visit_vec(x: &PayloadRows, n: &mut Node) -> Status {
        let len = x.len();
        let mut children: Vec<&dyn Item> = Vec::with_capacity(len);
        for triple in x {
            children.push(triple);
        }
        let count = len as u64;
        grouped(n, [&children, &[&count]])
    }
    #[inline(never)]
    fn grouped(n: &mut Node, parts: [&[&dyn Item]; 2]) -> Status {
        let Node::Children(c) = n else {
            return Err(Error::Children);
        };
        let slots: &mut [_; 2] = c.as_mut_slice().try_into().map_err(|_| Error::WrongCount)?;
        for (items, slot) in parts.into_iter().zip(slots) {
            for item in items {
                item.visit(slot.get_or_insert_with(|| item.create()))?;
            }
        }
        Ok(())
    }
    impl Item for [[u64; 4]; 3] {
        fn create(&self) -> Node {
            Node::Children(vec![None, None])
        }
        fn visit(&self, n: &mut Node) -> Status {
            visit_triple(self, n)
        }
    }
    impl Item for u64 {
        fn create(&self) -> Node {
            time_new()
        }
        fn visit(&self, n: &mut Node) -> Status {
            visit_count(self, n)
        }
    }
}
use vector::{new_vec, visit_vec};
fn singleton() -> Node {
    Node::Children(vec![None])
}
#[inline(always)]
fn nested(x: &PayloadRows, out: &mut Node) -> Status {
    let Node::Children(c) = out else {
        return Err(Error::Children);
    };
    let [slot] = c.as_mut_slice() else {
        return Err(Error::WrongCount);
    };
    if slot.is_none() {
        *slot = Some(new_vec(x));
    }
    // SAFETY: the slot held a node or we just installed one.
    visit_vec(x, unsafe { slot.as_mut().unwrap_unchecked() })
}

trait Item {
    fn visit(&self, n: &mut Node) -> Status;
    fn create(&self) -> Node;
}
impl Item for [u64; 2] {
    fn create(&self) -> Node {
        time_new()
    }
    fn visit(&self, n: &mut Node) -> Status {
        time_visit(self, n)
    }
}
impl Item for PayloadRows {
    fn create(&self) -> Node {
        singleton()
    }
    #[inline(always)]
    fn visit(&self, n: &mut Node) -> Status {
        nested(self, n)
    }
}
#[inline(always)]
fn pair(out: &mut Node, parts: [&dyn Item; 2]) -> Status {
    let Node::Children(c) = out else {
        return Err(Error::Children);
    };
    let slots: &mut [_; 2] = c.as_mut_slice().try_into().map_err(|_| Error::WrongCount)?;
    for (slot, item) in slots.iter_mut().zip(parts) {
        // The discarded value is always None. The constructor cannot access the slot.
        if slot.is_none() {
            std::mem::forget(slot.replace(item.create()));
        }
        // SAFETY: an absent slot was initialized above.
        item.visit(unsafe { slot.as_mut().unwrap_unchecked() })?;
    }
    Ok(())
}

impl Item for Row {
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> Status {
        pair(out, [&self.0, &self.1])
    }
    #[inline(never)]
    fn create(&self) -> Node {
        Node::Children(vec![None, None])
    }
}
#[unsafe(no_mangle)]
fn as_item(row: &Row) -> &dyn Item {
    row
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Row> as *const ());
    std::hint::black_box(new_vec as fn(&PayloadRows) -> Node);
    std::hint::black_box(std::ptr::drop_in_place::<Option<Node>> as *const ());
}

const _: () = {
    assert!(size_of::<Row>() == 40 && align_of::<Row>() == 8);
    assert!(std::mem::offset_of!(Row, 1) == 16);
    assert!(size_of::<Option<Node>>() == 24 && size_of::<Status>() == 1);
};
