// SPDX-License-Identifier: MIT
pub struct Permit(pub Ref<1>, pub u64);
extern "Rust" {
    fn permit(p: &mut Permit);
}
impl Drop for Permit {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { permit(self) }
    }
}
