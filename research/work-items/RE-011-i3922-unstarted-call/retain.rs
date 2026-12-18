pub fn keep_work() {
    black_box(std::ptr::drop_in_place::<Work<true>> as unsafe fn(*mut Work<true>));
}
