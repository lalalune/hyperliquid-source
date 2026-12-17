#[track_caller]
pub fn report(code: usize) {
    eprintln!(
        "registry length mismatch {code} at {}",
        std::panic::Location::caller()
    )
}
