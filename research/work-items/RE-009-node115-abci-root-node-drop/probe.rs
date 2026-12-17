use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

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
    let Node::Children(slots) = out else { return Err(Error::NotChildren) };
    let slots: &mut [Option<Node>; N] =
        slots.as_mut_slice().try_into().map_err(|_| Error::ChildCount)?;
    for (part, slot) in parts.into_iter().zip(slots) {
        for item in part {
            item.visit(slot.get_or_insert_with(|| item.children()))?;
        }
    }
    Ok(())
}

#[cfg(not(test))]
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

