// Keep a second user of the class field in the row compilation unit.
#[inline(never)]
pub fn account_class(info: &Info) -> Class {
    info.class
}
