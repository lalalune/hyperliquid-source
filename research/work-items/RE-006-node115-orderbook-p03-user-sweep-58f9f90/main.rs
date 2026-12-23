use lib::*;
fn main() {
    let mut b: Book = unsafe { std::mem::zeroed() };
    let mut j = Vec::new();
    s::sweep(std::hint::black_box(&mut b), &1, &mut j);
}
