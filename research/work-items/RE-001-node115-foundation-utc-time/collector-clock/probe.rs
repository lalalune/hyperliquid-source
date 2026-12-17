#[unsafe(no_mangle)]
pub fn sample() -> node115_base::time::NaiveDateTime {
    node115_base::time::utc_now()
}
fn main() {
    std::hint::black_box(sample());
}
