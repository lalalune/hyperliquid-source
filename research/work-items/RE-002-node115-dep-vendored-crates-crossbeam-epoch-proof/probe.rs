// Compile only. Force the default crossbeam-epoch TLS handle into a consumer.
fn main() {
    std::hint::black_box(crossbeam_epoch::pin());
}
