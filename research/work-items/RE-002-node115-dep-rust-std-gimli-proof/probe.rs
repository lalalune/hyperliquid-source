fn main() {
    println!("{}", std::backtrace::Backtrace::force_capture());
}
