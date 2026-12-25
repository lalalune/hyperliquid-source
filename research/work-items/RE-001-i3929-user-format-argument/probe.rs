#[repr(C)]
struct Pair(usize, usize);
extern "Rust" {
    fn render(x: *const u8, y: usize) -> bool;
    fn output(
        x: usize,
        y: usize,
        pattern: *const u8,
        arg: &(*const u8, unsafe fn(*const u8, usize) -> bool),
    ) -> bool;
}
#[inline(never)]
unsafe fn display(p: &&&[u8; 20], q: &Pair) -> bool {
    let value = ***p;
    let arg = (
        value.as_ptr(),
        render as unsafe fn(*const u8, usize) -> bool,
    );
    output(q.0, q.1, b"\x05User(\xc0\x01)\0".as_ptr(), &arg)
}
fn main() {
    std::hint::black_box(display as *const ());
}
