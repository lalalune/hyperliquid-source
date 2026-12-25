
/// Two functions behind the matched one, without and with a landing pad.
pub struct ZzGuard(fn());
impl Drop for ZzGuard {
    fn drop(&mut self) {
        (self.0)()
    }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn zz_tail_plain(x: &mut u64) {
    *x = x.rotate_left(7) ^ 1;
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn zz_tail_unwind(f: fn(), g: fn()) {
    let _guard = ZzGuard(g);
    f();
}
#[used]
static ZZ_TAIL_USED: (fn(&mut u64), fn(fn(), fn())) = (zz_tail_plain, zz_tail_unwind);
