// Appended to the harness reader crate: two never-inlined users of the io::Error drop, so that it stays a function of its own.
// This is a build device (see the second-band packets), not a claim about the node.

trait KeepIoDrop {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
impl KeepIoDrop for Json {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) { black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) { black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
}
#[inline(never)]
pub fn keep_drop_band() {
    black_box([<Json as KeepIoDrop>::one::<u8> as *const (), <Json as KeepIoDrop>::two::<u8> as *const ()]);
}
