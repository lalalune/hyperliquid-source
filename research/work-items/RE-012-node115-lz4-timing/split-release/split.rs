include!("../window-release/window.rs");
#[unsafe(no_mangle)]
static RECORD: unsafe fn(*mut Record) = std::ptr::drop_in_place;
