fn main() {
    let data: &[u8] = std::hint::black_box(&[]);
    rmp_fee_trials::read(data);
}
