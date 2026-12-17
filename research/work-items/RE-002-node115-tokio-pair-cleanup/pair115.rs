//! Layout probe only. The callbacks model opaque, independently droppable fields.
//! Retaining function pointers lets rustc emit the cleanup paths without running them.
#[repr(C)]
struct Field<const N: usize> {
    #[cfg(no_receiver)]
    cleanup: fn(),
    #[cfg(not(no_receiver))]
    cleanup: fn(&mut Self),
    rest: [usize; N],
}

impl<const N: usize> Drop for Field<N> {
    #[inline(never)]
    fn drop(&mut self) {
        #[cfg(no_receiver)]
        (self.cleanup)();
        #[cfg(not(no_receiver))]
        (self.cleanup)(self);
    }
}

#[repr(C)]
struct Pair<const A: usize, const B: usize>(Field<A>, Field<B>);

fn retain<const A: usize, const B: usize>() {
    let drop_pair: unsafe fn(*mut Pair<A, B>) = std::ptr::drop_in_place;
    std::hint::black_box(drop_pair);
}

fn main() {
    retain::<19, 18>(); // 160, 152
    retain::<21, 15>(); // 176, 128
    retain::<29, 7>(); // 240, 64
    retain::<46, 6>(); // 376, 56
    retain::<63, 161>(); // 512, 1296
    retain::<27, 9>(); // old split control
    retain::<20, 16>(); // one word below 176
}
