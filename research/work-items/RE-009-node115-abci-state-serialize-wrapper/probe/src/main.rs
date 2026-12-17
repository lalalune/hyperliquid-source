include!("model.rs");

fn main() {
    let e = Exchange(vec![1, 2]);
    let v = save(std::hint::black_box(&e));
    std::hint::black_box(v);
}
