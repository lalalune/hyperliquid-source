// Independently authored from #115 instructions and literal; MIT.
// The callee is an unresolved Rust-ABI import. This is never linked or run.
extern "Rust" {
    fn uninhabited_failure(message: &str) -> !;
}
#[no_mangle]
pub fn no_voter_failure() -> ! {
    unsafe { uninhabited_failure("attempted to instantiate uninhabited type `l1::hard_quorum_policy::NoVoter`") }
}
