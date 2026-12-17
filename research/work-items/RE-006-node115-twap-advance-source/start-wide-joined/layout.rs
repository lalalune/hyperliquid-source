// Input reads only initialized scalar fields. f64 accepts every duration bit
// pattern. The opaque trailing span covers the counter and due key.
const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Order>() == size_of::<Input>());
    assert!(align_of::<Order>() == align_of::<Input>());
    assert!(offset_of!(Order, params) == 0 && offset_of!(Input, flags) == 32);
    assert!(offset_of!(Order, millis) == 40 && offset_of!(Input, millis) == 40);
    assert!(offset_of!(Order, filled) == 48 && offset_of!(Input, filled) == 48);
    assert!(offset_of!(Order, other) == 56 && offset_of!(Input, value) == 56);
    assert!(offset_of!(Order, counter) == 64 && offset_of!(Order, due) == 72);
    assert!(offset_of!(Order, user) == 84);
    assert!(offset_of!(Payload, detail) == 0 && offset_of!(Payload, status) == 120);
    assert!(offset_of!(Payload, id) == 144 && offset_of!(Payload, time) == 152);
    assert!(offset_of!(Payload, user) == 164 && size_of::<Event>() == 712);
};

// Preserve the general writer ABI for nonzero fills as well as new orders.
#[no_mangle]
pub fn view() -> fn(&Input, &Context) -> Output {
    describe
}
