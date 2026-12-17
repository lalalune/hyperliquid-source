#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Branch {
    first: Vec<u8>,
    second: Vec<u8>,
    nested: Vec<Branch>,
    last: Vec<u8>,
    opaque: [u64; 9],
}
pub struct Entry {
    chunks: Option<Vec<[u8; 32]>>,
    branch: Branch,
    opaque: [u64; 13],
}
/// Caller must supply initialized Vec<Entry> storage when its first word is nonnegative.
/// Negative states carry no owned allocation. This is a compiler-layout experiment.
#[unsafe(no_mangle)]
pub unsafe fn pending_native(p: *mut Vec<Entry>) {
    if unsafe { p.cast::<isize>().read() } >= 0 {
        unsafe { drop(p.read()) }
    }
}

fn main() {
    std::hint::black_box(pending_native as unsafe fn(*mut Vec<Entry>));
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{ManuallyDrop, offset_of, size_of};
    #[test]
    fn native_layout_and_empty_boundaries() {
        assert_eq!(size_of::<Branch>(), 168);
        assert_eq!(offset_of!(Branch, nested), 48);
        assert_eq!(offset_of!(Branch, last), 72);
        assert_eq!(size_of::<Entry>(), 296);
        assert_eq!(offset_of!(Entry, branch), 0);
        assert_eq!(offset_of!(Entry, chunks), 168);
        let mut v = ManuallyDrop::new(Vec::<Entry>::with_capacity(2));
        let p: *mut Vec<Entry> = &mut *v;
        let words = unsafe { std::slice::from_raw_parts(p.cast::<usize>(), 3) };
        assert_eq!(words[0], 2);
        assert_eq!(words[1], v.as_ptr() as usize);
        assert_eq!(words[2], 0);
        unsafe { pending_native(p) };
        let mut empty = ManuallyDrop::new(Vec::<Entry>::new());
        unsafe { pending_native(&mut *empty) };
        for tag in [1usize << 63, (1usize << 63) + 1, usize::MAX] {
            let mut raw = [tag, 0, usize::MAX];
            unsafe { pending_native(raw.as_mut_ptr().cast()) };
            assert_eq!(raw, [tag, 0, usize::MAX]);
        }
    }
}
