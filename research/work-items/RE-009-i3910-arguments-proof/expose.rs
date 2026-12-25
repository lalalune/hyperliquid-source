include!("allocator.rs");

/// Keep the accessor reachable from the probe's exported symbol.
#[unsafe(no_mangle)]
pub fn expose() -> &'static str {
    base::build_mode::cached_arguments()
}
