// MIT. Independently authored from #115 static instructions; opaque call boundaries.
#![allow(improper_ctypes)]
use std::mem::MaybeUninit;
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct LookupResult { pub words: [u64; 14] }
#[repr(C)]
pub struct Pending { pub capacity: usize, pub name: *const u8, pub len: usize, pub opaque: [u64; 4] }
#[repr(C)]
pub struct Context {
    pub prefix: [u8; 0x188],
    pub mode: usize, pub base: usize, pub head: usize, pub count: usize,
    pub gap: [u8; 0x80],
    pub pending: *const Pending, pub pending_count: usize,
}
extern "Rust" {
    fn contains(needle: &str, haystack: &str) -> bool;
    fn lookup(registry: *const u8, name: &str) -> LookupResult;
    fn dispose(result: *mut LookupResult);
    fn find_name(iter: *mut [usize; 9], name: &&str, output: *mut u8) -> bool;
}
/// Safety: native-like initialized descriptors and readable pending name slices;
/// callees obey the declared contracts. No arbitrary corrupted pointer inputs.
#[no_mangle]
pub unsafe fn collision(name: &str, registry: *const u8, context: &Context) -> bool {
    if contains("spot", name) { return true; }
    {
    let result = lookup(registry, name);
    if result.words[0] as u16 == 0x1a2 { return true; }
    let mut owned = result;
    if owned.words[0] as u16 == 0x1a2 { return true; }
    dispose(&mut owned);
    }
    let (tag, first, end, second, second_end, remaining) = if context.mode == 1usize << 63 {
        let nonempty = context.base != 0;
        (nonempty as usize, 0, context.base, context.head, nonempty as usize,
         if nonempty { context.count } else { 0 })
    } else {
        let (start, end, tail) = if context.count == 0 { (0, 0, 0) } else {
            let start = context.head.wrapping_sub(if context.head >= context.mode {context.mode} else {0});
            let room = context.mode.wrapping_sub(start);
            if context.count > room { (start, context.mode, context.count.wrapping_sub(room)) }
            else { (start, start.wrapping_add(context.count), 0) }
        };
        (2, context.base.wrapping_add(start.wrapping_mul(104)),
         context.base.wrapping_add(end.wrapping_mul(104)), context.base,
         context.base.wrapping_add(tail.wrapping_mul(104)), tail)
    };
    let mut iter = [tag, first, end, second, second_end, 0, end, second, remaining];
    let mut output = MaybeUninit::<[u8; 40]>::uninit();
    if find_name(&mut iter, &name, output.as_mut_ptr().cast()) { return true; }
    for i in 0..context.pending_count {
        let row = &*context.pending.add(i);
        if row.len == name.len() && std::slice::from_raw_parts(row.name, row.len) == name.as_bytes() {
            return true;
        }
    }
    false
}
