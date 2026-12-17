// Link the distributed backtrace implementation. The probe is never run.
fn main() {
    println!("{:?}", std::backtrace::Backtrace::force_capture());
}
