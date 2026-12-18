// Independently authored from node #115 instructions. MIT.
#![allow(unsafe_op_in_unsafe_fn)]
#[repr(C)]
pub struct Row {
    pub key: [u8; 24],
    pub code_capacity: usize,
    pub code_pointer: *mut u8,
    pub code_length: usize,
    pub history: [usize; 4],
    pub counters: [usize; 3],
}
#[repr(C)]
pub struct Drain { pub front: [usize;4], pub back: [usize;4], pub remaining: usize }
unsafe extern "Rust" {
    fn history_next(drain: &mut Drain) -> [usize;3];
    fn release(pointer: *mut u8, size: usize, flags: usize);
}
#[unsafe(no_mangle)]
pub unsafe fn drop_referrer(row: &mut Row) {
    if row.code_capacity != 0 {
        release(row.code_pointer, row.code_capacity, 0);
    }
    if row.history[0] == 1usize << 63 {
        let root = row.history[1];
        let (tag, height, remaining) = if root != 0 {
            (1, row.history[2], row.history[3])
        } else { (0, 0, 0) };
        let mut drain = Drain {
            front: [tag, 0, root, height],
            back: [tag, 0, root, height],
            remaining,
        };
        while history_next(&mut drain)[0] != 0 {}
    } else if row.history[0] != 0 {
        release(row.history[1] as *mut u8, row.history[0].wrapping_mul(32), 0);
    }
}
