#![crate_type = "lib"]
#[repr(C, align(16))]
pub struct Report {
    code: u16,
    payload: [core::mem::MaybeUninit<u8>; 110],
}
unsafe extern "Rust" {
    fn apply(
        state: *mut u8,
        index: u64,
        user: *const [u8; 20],
        outgoing: bool,
        amount: u64,
    ) -> Report;
    fn dispose(report: *mut Report);
}
#[no_mangle]
pub unsafe fn restore(state: *mut u8, source: Option<u64>, user: *const [u8; 20], amount: u64) {
    if let Some(index) = source {
        let result = apply(state, index, user, false, amount);
        if result.code != 0x1a2 {
            let mut error = result;
            dispose(&mut error);
        }
    }
}
