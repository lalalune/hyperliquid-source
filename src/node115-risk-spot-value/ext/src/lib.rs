#[inline(never)]
#[track_caller]
pub fn report(kind: bool) {
    std::hint::black_box((kind, std::panic::Location::caller()));
}
