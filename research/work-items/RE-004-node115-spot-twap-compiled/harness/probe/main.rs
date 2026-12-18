#[no_mangle]
#[inline(never)]
pub fn lookup(t: &u64, k: usize) -> Result<Option<(u64, bool)>, twap_views::Error> {
    std::hint::black_box((t, k));
    std::hint::black_box(Ok(None))
}
fn main() {
    std::hint::black_box((
        twap_views::trigger as *const (),
        twap_views::running as *const (),
    ));
}
