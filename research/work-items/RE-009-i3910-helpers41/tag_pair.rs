// MIT. A shared 200-byte choice payload in an owner and an in-place guard.
#![allow(dead_code)]
include!(env!("ALLOCATOR"));
#[repr(C)]
struct Value([usize; 21]);
unsafe extern "C-unwind" { fn release(value: *mut usize); }

impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self.0.as_mut_ptr()) }
    }
}

enum Row {
    Indexed([usize; 3], Value),
    Plain(Value),
}
#[repr(C)]
struct Owner<T>(*mut T, usize, usize);
impl<T> Drop for Owner<T> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop(Vec::from_raw_parts(self.0, self.1, self.2)) }
    }
}
struct Guard(*mut Row, *mut Row);
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            let n = self.1.offset_from_unsigned(self.0);
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.0, n));
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Guard> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner<Row>> as *const ());
}
