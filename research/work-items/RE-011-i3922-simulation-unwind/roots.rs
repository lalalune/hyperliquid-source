// MIT. Separate cleanup roots to retain the boundaries below Result.
#[inline(never)]
pub fn keep() {
    black_box(std::ptr::drop_in_place::<Outcome> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Execution> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Account> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Api> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Output> as unsafe fn(_));
}
