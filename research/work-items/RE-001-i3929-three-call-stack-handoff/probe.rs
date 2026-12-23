type State = [usize; 9];
type Local = [usize; 6];
extern "Rust" {
    fn a(x: usize, y: usize, z: usize) -> usize;
    fn b(s: &State, r: usize, z: usize) -> Local;
    fn c(x: &mut Local);
}
#[inline(never)]
fn first(x: usize, y: usize, z: usize) -> usize {
    unsafe { a(x, y, z) }
}
#[inline(never)]
fn second(s: &State, r: usize, z: usize) -> Local {
    unsafe { b(s, r, z) }
}
#[inline(never)]
fn last(x: &mut Local) {
    unsafe { c(x) }
}
fn build(s: &State, z: usize) {
    let r = first(s[7], s[8], z);
    let mut x = second(s, r, z);
    last(&mut x)
}
fn main() {
    std::hint::black_box(build as *const ());
}
