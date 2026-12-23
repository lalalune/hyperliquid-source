type ResultBlock = [u8; 20];
extern "C" {
    fn opaque(out: *mut ResultBlock, n: usize, token: *mut u8);
}
#[inline(never)]
#[no_mangle]
unsafe fn produce(n: usize, token: *mut u8) -> ResultBlock {
    let mut out = std::mem::MaybeUninit::uninit();
    opaque(out.as_mut_ptr(), n, token);
    out.assume_init()
}
unsafe fn build() -> ResultBlock {
    let mut token = std::mem::MaybeUninit::<u8>::uninit();
    produce(1, token.as_mut_ptr())
}
fn main() {
    std::hint::black_box(build as *const ());
}
