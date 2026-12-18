use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn blake3_update(context: *mut u8, input: *const u8, len: usize);
}

struct Jemalloc;

fn flags(layout: Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match flags(layout) {
            0 => unsafe { malloc(layout.size()) },
            flags => unsafe { mallocx(layout.size(), flags) },
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

use std::io::{BufWriter, Write};

// Layout stand-in for blake3 1.8.5 Hasher, established by the prior
// RE-009-node115-abci-root-node-drop static payload packet.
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
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        unsafe {
            blake3_update(self as *mut Self as *mut u8, buf.as_ptr(), buf.len());
        }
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

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Error {
    Unseen0,
    NotChildren,
    Unseen2,
    ChildCount,
}

pub trait Visit {
    fn visit(&self, out: &mut Node) -> Result<(), Error>;
    fn children(&self) -> Node;
}

#[inline(never)]
pub fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Result<(), Error> {
    let Node::Children(slots) = out else {
        return Err(Error::NotChildren);
    };
    let slots: &mut [Option<Node>; N] = slots
        .as_mut_slice()
        .try_into()
        .map_err(|_| Error::ChildCount)?;
    for (part, slot) in parts.into_iter().zip(slots) {
        for item in part {
            item.visit(slot.get_or_insert_with(|| item.children()))?;
        }
    }
    Ok(())
}

fn main() {
    std::hint::black_box([
        group::<1> as *const (),
        group::<2> as *const (),
        group::<3> as *const (),
        group::<4> as *const (),
        group::<5> as *const (),
        group::<6> as *const (),
        group::<7> as *const (),
        group::<8> as *const (),
        group::<9> as *const (),
        group::<10> as *const (),
    ]);
}
