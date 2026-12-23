#![crate_type = "lib"]
type Triple = [usize; 3];
#[repr(C)]
pub struct Right<'a> {
    len: &'a usize,
    mid: &'a usize,
    split: &'a [usize; 2],
    data: &'a u8,
    count: usize,
    output: Triple,
}
pub struct Tail([usize; 8]);
extern "Rust" {
    fn opaque_release(t: &mut Tail);
    fn opaque_helper(
        n: usize,
        migrated: bool,
        a: usize,
        b: usize,
        data: &u8,
        count: usize,
        output: Triple,
    ) -> Triple;
}
#[inline(never)]
fn helper(
    n: usize,
    migrated: bool,
    a: usize,
    b: usize,
    data: &u8,
    count: usize,
    output: Triple,
) -> Triple {
    unsafe { opaque_helper(n, migrated, a, b, data, count, output) }
}
#[inline(never)]
fn release(t: &mut Tail) {
    unsafe { opaque_release(t) }
}
impl Drop for Tail {
    fn drop(&mut self) {
        release(self)
    }
}
#[repr(C)]
pub struct Job<'a>(Option<Right<'a>>, Tail);
#[no_mangle]
pub fn run(job: Job, stolen: bool) -> Triple {
    let Right {
        len,
        mid,
        split,
        data,
        count,
        output,
    } = job.0.unwrap();
    helper(*len - *mid, stolen, split[0], split[1], data, count, output)
}
