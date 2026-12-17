#[repr(C, align(16))]
pub struct Builder {
    prefix: [u64; 112],
    forks: [u64; 6],
}
extern "Rust" {
    fn external_cleanup(b: &mut Builder);
    fn prev(b: Builder) -> Builder;
    fn external_insert(f: &mut [u64; 6], k: u8, c: Condition);
}
impl Drop for Builder {
    fn drop(&mut self) {
        unsafe { cleanup(self) }
    }
}
pub enum Condition {
    Ttd(Option<u64>, u64, [u64; 4]),
    Block(u64),
    Other(u64),
    Time(u64),
    Never,
}
impl Builder {
    #[inline(always)]
    fn add(mut self, k: u8) -> Self {
        unsafe { insert(&mut self.forks, k, Condition::Block(0)) };
        self
    }
}
#[no_mangle]
pub fn pair(mut b: Builder) -> Builder {
    b = unsafe { prev(b) }.add(10);
    b.add(11)
}
#[inline(never)]
unsafe fn cleanup(b: &mut Builder) {
    external_cleanup(b)
}
#[inline(never)]
unsafe fn insert(f: &mut [u64; 6], k: u8, c: Condition) {
    external_insert(f, k, c)
}
