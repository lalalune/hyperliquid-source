#![allow(dead_code)]
include!("alloc.rs");
use model::{Handle, Shared};
#[repr(C)]
struct Tx {
    v: Vec<Box<dyn Send>>,
    text: Option<String>,
    extra: Vec<Box<dyn Send>>,
    pad: [u8; 296],
}
#[repr(C)]
struct Journal {
    v: Vec<Box<dyn Send>>,
    text: Option<String>,
    pad: [u8; 256],
}
#[cfg(not(normal_option))]
struct Local {
    handle: std::cell::UnsafeCell<Handle>,
    message: Storage,
}
#[cfg(normal_option)]
struct Local {
    handle: Handle,
    message: Option<String>,
}
#[repr(C)]
struct Frame(Box<dyn Send>, [u8; 496]);
#[repr(C)]
struct Stack([u64; 2], Vec<Frame>);
#[repr(C)]
struct Context {
    block: [u64; 28],
    tx: Tx,
    shared: Shared,
    db: [u64; 3],
    journal: Journal,
    local: Local,
    error: Option<String>,
    pad: u64,
}
#[repr(C)]
struct Container {
    context: Context,
    table: Box<[u64; TABLE]>,
    extra: [u64; 3],
    stack: Stack,
}
#[used]
#[no_mangle]
static KEEP: unsafe fn(*mut Container) = std::ptr::drop_in_place::<Container>;
fn main() {}

#[used]
#[no_mangle]
static KEEP2: unsafe fn(*mut Tx) = std::ptr::drop_in_place::<Tx>;

#[repr(C)]
struct Storage {
    capacity: isize,
    ptr: std::ptr::NonNull<u8>,
    length: usize,
}
impl Drop for Storage {
    #[inline]
    fn drop(&mut self) {
        if self.capacity != isize::MIN {
            // SAFETY: all present buffers come from Vec::into_raw_parts and retain sole ownership.
            unsafe {
                drop(Vec::from_raw_parts(
                    self.ptr.as_ptr(),
                    self.length,
                    self.capacity as usize,
                ))
            }
        }
    }
}

#[cfg(not(short_table))]
const TABLE: usize = 320;
#[cfg(short_table)]
const TABLE: usize = 319;

impl From<Option<String>> for Storage {
    fn from(value: Option<String>) -> Self {
        match value {
            None => Self {
                capacity: isize::MIN,
                ptr: std::ptr::NonNull::dangling(),
                length: 0,
            },
            Some(text) => {
                let (ptr, length, capacity) = text.into_bytes().into_raw_parts();
                Self {
                    capacity: capacity as isize,
                    ptr: std::ptr::NonNull::new(ptr).unwrap(),
                    length,
                }
            }
        }
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Context, tx) == 0xe0);
    assert!(offset_of!(Context, shared) == 0x250);
    assert!(offset_of!(Context, journal) == 0x270);
    assert!(offset_of!(Context, local) == 0x3a0);
    assert!(offset_of!(Context, local.handle) == 0x3b8);
    assert!(offset_of!(Context, local.message) == 0x3a0);
    assert!(offset_of!(Context, error) == 0x3c0);
    assert!(offset_of!(Container, table) == 0x3e0);
    assert!(offset_of!(Container, stack.1) == 0x410);
    assert!(size_of::<Frame>() == 512);
};
