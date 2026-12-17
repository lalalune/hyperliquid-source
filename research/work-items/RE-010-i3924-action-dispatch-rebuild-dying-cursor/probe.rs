//! Independent #115 destructive display-name tree cursor. MIT.
#![no_std]
#[repr(C)]
pub struct Cursor {
    pub tag: u64,
    pub node: *mut u8,
    pub height: usize,
    pub index: usize,
    pub back: [usize; 4],
    pub remaining: usize,
}
#[repr(C)]
pub struct Handle {
    pub node: *mut u8,
    pub height: usize,
    pub index: usize,
}
unsafe extern "C" {
    fn release_node(node: *mut u8, size: usize, flags: usize);
    fn cursor_failure(kind: usize) -> !;
}
unsafe fn parent(n: *mut u8) -> *mut u8 { unsafe { n.cast::<*mut u8>().read() } }
unsafe fn child(n: *mut u8, i: usize) -> *mut u8 { unsafe { n.add(0x1f0 + i*8).cast::<*mut u8>().read() } }
unsafe fn count(n: *mut u8) -> usize { unsafe { n.add(0x1ee).cast::<u16>().read() as usize } }
unsafe fn parent_index(n: *mut u8) -> usize { unsafe { n.add(0x1ec).cast::<u16>().read() as usize } }
unsafe fn leftmost(mut n: *mut u8, h: usize) -> *mut u8 {
    for _ in 0..h { n = unsafe { child(n, 0) }; } n
}
#[inline(always)]
unsafe fn release(n: *mut u8, height: usize) {
    unsafe { release_node(n, if height == 0 {0x1f0} else {0x250}, 0) }
}
/// Requires exclusive, valid native nodes and a valid cursor; release must return.
/// None writes only out.node. The other output words are deliberately untouched.
/// Values in already yielded slots must have been moved before the next call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dying_next(out: &mut Handle, cursor: &mut Cursor) {
    if cursor.remaining == 0 {
        let tag = cursor.tag;
        let mut n = cursor.node;
        let mut h = cursor.height;
        let idx = cursor.index;
        cursor.tag = 0;
        if tag == 1 {
            if n.is_null() { n = unsafe { leftmost(h as *mut u8, idx) }; h = 0; }
            loop {
                let p = unsafe { parent(n) };
                unsafe { release(n, h) };
                if p.is_null() { break; }
                n = p; h += 1;
            }
        }
        out.node = core::ptr::null_mut();
        return;
    }
    cursor.remaining -= 1;
    if cursor.tag as u32 != 1 { unsafe { cursor_failure(1) } }
    let mut n = cursor.node;
    let mut h = cursor.height;
    let mut idx = cursor.index;
    if n.is_null() {
        n = unsafe { leftmost(h as *mut u8, idx) };
        h = 0; idx = 0;
        cursor.tag = 1; cursor.node = n; cursor.height = 0; cursor.index = 0;
    }
    while idx >= unsafe { count(n) } {
        let p = unsafe { parent(n) };
        if p.is_null() {
            unsafe { release(n, h); cursor_failure(2) }
        }
        idx = unsafe { parent_index(n) };
        unsafe { release(n, h) };
        n = p; h += 1;
    }
    let (next, next_index) = if h == 0 { (n, idx+1) }
        else { (unsafe { leftmost(child(n, idx+1), h-1) }, 0) };
    out.node = n; out.height = h; out.index = idx;
    cursor.node = next; cursor.height = 0; cursor.index = next_index;
}
