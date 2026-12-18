//! A trait method that only forwards to an out-of-line body compiles to one tail jump.

pub struct Inner<T>(T);
pub struct Outer<T>(Inner<T>);

unsafe extern "Rust" {
    safe fn body(x: *const u8, out: &mut [u64; 3]) -> u8;
}

impl<T> Inner<T> {
    #[inline(never)]
    fn visit(&self, out: &mut [u64; 3]) -> u8 {
        body(std::ptr::from_ref(self).cast(), out) ^ 1
    }
}

impl Outer<u64> {
    #[unsafe(no_mangle)]
    pub fn forward(&self, out: &mut [u64; 3]) -> u8 {
        self.0.visit(out)
    }
}
