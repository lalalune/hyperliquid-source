// MIT. In the RE-002-node115-perpdex-owner-drop probe, select the large
// +0x1108 field (F13) with the Gs collection layout. Keep the drop out of line.
#[no_mangle] #[used]
pub static LARGE_STATE: unsafe fn(*mut Outer<F13, Gs>) = std::ptr::drop_in_place::<Outer<F13, Gs>>;
