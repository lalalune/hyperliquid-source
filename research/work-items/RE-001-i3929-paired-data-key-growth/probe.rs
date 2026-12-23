#[repr(C)]
struct Writer(Vec<u8>, [u8; 3], u8);
extern "Rust" {
    fn send(out: &mut usize, p: &mut Writer, tag: &str, v: usize);
}
#[inline(never)]
fn finish(out: &mut usize, p: &mut Writer, tag: &str, v: usize) {
    unsafe { send(out, p, tag, v) }
}
#[inline(never)]
fn build(out: &mut usize, p: &mut Writer, v: usize) {
    if p.2 == 1 {
        p.0.extend_from_slice(&[0xa4]);
        p.0.extend_from_slice(b"data")
    }
    finish(out, p, "Unvalidated", v)
}
fn main() {
    std::hint::black_box(finish as *const ());
    std::hint::black_box(build as *const ());
}
