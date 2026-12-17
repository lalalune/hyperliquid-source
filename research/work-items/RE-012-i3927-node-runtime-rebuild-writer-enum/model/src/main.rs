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
// Enum ordering follows the independently authored low-snapshot-cleanup probe.
// Names are hypotheses; only native layout and compiled effects are compared.
pub enum Pending {
    EmptyA,
    Entries(Vec<Entry>),
    EmptyB,
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Pending> as unsafe fn(*mut Pending));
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
        unsafe { std::ptr::drop_in_place(p) };
        assert_eq!(size_of::<Pending>(), 24);
        drop(Pending::EmptyA);
        drop(Pending::EmptyB);
        drop(Pending::Entries(Vec::new()));
        let entries = (0..4)
            .map(|i| Entry {
                chunks: if i == 0 { None } else { Some(vec![[1; 32]; i]) },
                branch: Branch {
                    first: vec![2; i],
                    second: vec![3; i],
                    nested: vec![],
                    last: vec![4; i],
                    opaque: [0; 9],
                },
                opaque: [0; 13],
            })
            .collect();
        drop(Pending::Entries(entries));
    }
}
