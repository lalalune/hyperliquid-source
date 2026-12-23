type State = [usize; 3];
type Response = [u8; 32];
extern "Rust" {
    fn pair_raw(a: usize, b: usize, x: &usize) -> Response;
    fn other_raw(s: &State, x: &usize) -> usize;
}
#[inline(never)]
fn pair(a: usize, b: usize, x: &usize) -> Response {
    unsafe { pair_raw(a, b, x) }
}
#[inline(never)]
fn other(s: &State, x: &usize) -> usize {
    unsafe { other_raw(s, x) }
}
fn build(x: usize, s: &State) -> Result<usize, u8> {
    let bad = if s[0] == (1 << 63) {
        s[1] == 0 || pair(s[1], s[2], &x)[0] != 0
    } else {
        other(s, &x) != 0
    };
    if bad {
        Err(0)
    } else {
        Ok(x)
    }
}
fn main() {
    std::hint::black_box(build as *const ());
}
