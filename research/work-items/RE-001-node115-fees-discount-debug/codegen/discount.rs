#[repr(transparent)]
struct Rate(f64);

impl std::fmt::Debug for &Rate {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug)]
#[allow(dead_code)]
struct Discount(Rate);

fn main() {
    let value = 0.25_f64;
    std::hint::black_box(&&value as &dyn std::fmt::Debug);
    println!("{:?}", std::hint::black_box(Discount(Rate(value))));
}
