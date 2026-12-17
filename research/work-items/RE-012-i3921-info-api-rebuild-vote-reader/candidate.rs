// Independently authored from node #115 instruction observations. MIT.
#![allow(dead_code)]
#[repr(C)]
pub struct Snapshot { pub prefix: [u8; 0x4bc8], pub state: [usize; 4] }
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Cursor(pub [usize; 9]);
#[repr(C)]
pub struct Rows { pub capacity: usize, pub pointer: usize, pub length: usize }
unsafe extern "Rust" {
    fn collect(cursor: &mut Cursor) -> Rows;
    fn small_sort(pointer: usize, length: usize);
    fn large_sort(pointer: usize, length: usize, closure: &mut *mut u8);
    fn release(rows: &mut Rows);
}
impl Drop for Rows { fn drop(&mut self) { unsafe { release(self) } } }
#[inline(always)]
pub fn cursor(state: &[usize;4]) -> Cursor {
    let capacity = state[0];
    if capacity == 1usize << 63 {
        let pointer = state[1];
        let head = state[2];
        let present = usize::from(pointer != 0);
        let count = if pointer != 0 { state[3] } else { 0 };
        Cursor([present, 0, pointer, head, present, 0, pointer, head, count])
    } else {
        let length = state[3];
        let head = state[2];
        let (start, end, tail) = if length == 0 { (0,0,0) } else {
            let start = head.wrapping_sub(if head >= capacity { capacity } else { 0 });
            let available = capacity.wrapping_sub(start);
            if length > available { (start,capacity,length.wrapping_sub(available)) }
            else { (start,start.wrapping_add(length),0) }
        };
        let pointer = state[1];
        let p = |n: usize| pointer.wrapping_add(n.wrapping_mul(0x130));
        Cursor([2,p(start),p(end),pointer,p(tail),0,p(end),pointer,tail])
    }
}
#[unsafe(no_mangle)]
pub unsafe fn vote_reader(snapshot: &Snapshot) -> Rows {
    let mut c = cursor(&snapshot.state);
    let rows = unsafe { collect(&mut c) };
    let mut byte = core::mem::MaybeUninit::<u8>::uninit();
    let mut closure = byte.as_mut_ptr();
    if rows.length >= 2 {
        if rows.length < 21 { unsafe { small_sort(rows.pointer,rows.length) }; }
        else { unsafe { large_sort(rows.pointer,rows.length,&mut closure) }; }
    }
    rows
}
