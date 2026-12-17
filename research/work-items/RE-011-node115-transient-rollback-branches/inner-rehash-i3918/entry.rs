extern crate std;
fn main() {
    let mut map = Transient::default();
    let record = std::hint::black_box([10; 88]);
    std::hint::black_box(rollback_transient_record(Some(&mut map), &record));
    std::hint::black_box(map);
}
