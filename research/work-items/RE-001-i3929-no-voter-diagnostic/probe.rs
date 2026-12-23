extern "C-unwind" {
    fn fail(p: *const u8, len: usize) -> !;
}
fn build() -> ! {
    let msg = "attempted to instantiate uninhabited type `l1::hard_quorum_policy::NoVoter`";
    unsafe { fail(msg.as_ptr(), msg.len()) }
}
fn main() {
    std::hint::black_box(build as *const ());
}
