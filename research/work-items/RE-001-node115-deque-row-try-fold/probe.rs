use std::{collections::VecDeque, hint::black_box};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Row([u64; 3], Vec<u64>);
fn main() {
    black_box(VecDeque::<Row>::clone as *const ());
}
impl Clone for Row {
    #[inline(always)]
    fn clone(&self) -> Self {
        #[cfg(not(control))]
        // SAFETY: Vec<u64> allocations cannot exceed isize::MAX bytes.
        unsafe {
            std::hint::assert_unchecked(self.1.len() <= isize::MAX as usize / size_of::<u64>());
        }
        Self(self.0, self.1.as_slice().to_vec())
    }
}
