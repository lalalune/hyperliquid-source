#[derive(Debug)]
#[allow(dead_code)]
struct Discount(f64);

fn main() {
    let value = 0.25_f64;
    std::hint::black_box(&&value as &dyn std::fmt::Debug);
    println!("{:?}", std::hint::black_box(Discount(value)));
}
