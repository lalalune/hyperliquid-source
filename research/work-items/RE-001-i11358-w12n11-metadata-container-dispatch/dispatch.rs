// SPDX-License-Identifier: MIT
// Independent recovery of 0x4d51ec0's dispatch and ownership boundary.
pub type Value = [u64; 9];
pub type Output = [u64; 23];
pub const ARRAY: u64 = 0x8000_0000_0000_0004;
pub trait Helpers {
    fn object(&mut self, out: &mut Output, moved: Value);
    fn array(&mut self, out: &mut Output, descriptor: &mut [u64]);
    fn invalid_type(&mut self, input: &mut Value) -> u64;
    fn release(&mut self, input: &mut Value);
}
struct Release<'a, H: Helpers> {
    input: &'a mut Value,
    helpers: &'a mut H,
    needed: bool,
}
impl<H: Helpers> Drop for Release<'_, H> {
    fn drop(&mut self) {
        if self.needed { self.helpers.release(self.input); }
    }
}
pub fn deserialize_container<H: Helpers>(out: &mut Output, input: &mut Value, helpers: &mut H) {
    let tag = input[0];
    let guard = Release { input, helpers, needed: (tag as i64) < 0 && tag != ARRAY };
    if tag == ARRAY {
        guard.helpers.array(out, &mut guard.input[1..]);
    } else if (tag as i64) >= 0 || tag == ARRAY + 1 {
        let moved = *guard.input;
        guard.helpers.object(out, moved);
    } else {
        let error = guard.helpers.invalid_type(guard.input);
        out[1] = error;
        out[0] = 7;
    }
}
