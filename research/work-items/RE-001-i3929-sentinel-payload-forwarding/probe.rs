#[repr(C)]
struct Input(usize, [usize; 4], [usize; 10]);
#[repr(C)]
struct Output {
    tag: usize,
    payload: [usize; 4],
}
extern "Rust" {
    fn load_raw(p: usize, x: u8) -> Input;
    fn finish_raw(i: Input) -> Output;
}
#[inline(never)]
fn load(p: usize, x: u8) -> Input {
    unsafe { load_raw(p, x) }
}
#[inline(never)]
fn finish(i: Input) -> Output {
    unsafe { finish_raw(i) }
}
#[inline(never)]
fn build(p: usize) -> Output {
    let i = load(p, 0);
    if i.0 == 1usize << 63 {
        Output {
            payload: i.1,
            tag: i.0,
        }
    } else {
        finish(i)
    }
}
fn main() {
    std::hint::black_box((build as *const (), load as *const ()));
}
