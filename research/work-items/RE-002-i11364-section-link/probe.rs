// Independent MIT probe: two functions with landing pads, one without, and one that nothing refers to.
extern "C" { fn step(value: u32); }
struct Guard(u32);
impl Drop for Guard { fn drop(&mut self) { unsafe { step(self.0) } } }
#[no_mangle] pub extern "C-unwind" fn plain(value: u32) -> u32 { value.wrapping_mul(3) }
#[no_mangle] pub extern "C-unwind" fn live(call: extern "C-unwind" fn(u32)) { let _guard = Guard(1); call(plain(2)); }
#[no_mangle] pub extern "C-unwind" fn unused(call: extern "C-unwind" fn(u32)) { let _guard = Guard(3); call(4); let _next = Guard(5); call(6); }
