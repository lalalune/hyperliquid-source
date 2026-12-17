// Arm 63 copies its key before the mode guard. A rejected request must
// never reach the mutation or be converted to the unit success tag.
#[inline(always)]
fn modify<P, V, C: Inner<P, V>>(c: &mut C, user: Key, v: &P) -> Result<C::Ok, C::Error> {
    (if c.mode() == 3 {
        Err(C::mode_error())
    } else {
        c.cuser_modify(user, v);
        Ok(())
    })
    .map(|()| C::ok())
}
