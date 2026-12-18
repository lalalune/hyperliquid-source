extern "Rust" {
    #[cold]
    fn report_overflow(kind: u8, loc: &'static std::panic::Location<'static>);
}

pub fn add(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => {
            unsafe { report_overflow(0, std::panic::Location::caller()) }
            a.saturating_add(b)
        }
    }
}
