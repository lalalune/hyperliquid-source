// Force both owning vector destructors to be addressable across codegen units.
#[unsafe(no_mangle)]
pub fn output() -> unsafe fn(*mut Vec<Output>) {
    std::ptr::drop_in_place::<Vec<Output>>
}
#[unsafe(no_mangle)]
pub fn groups() -> unsafe fn(*mut Vec<Checked<'static>>) {
    std::ptr::drop_in_place::<Vec<Checked<'static>>>
}
