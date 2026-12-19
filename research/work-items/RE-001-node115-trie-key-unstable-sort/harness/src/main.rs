//! Driver for the sort probe (project-authored, MIT).
fn main() {
    let mut a: Vec<keysort::E> = std::hint::black_box(Vec::new());
    keysort::by(&mut a);
    let mut b: Vec<(keysort::K, [u64; 4])> = std::hint::black_box(Vec::new());
    keysort::key(&mut b);
    std::hint::black_box((a, b));
}
