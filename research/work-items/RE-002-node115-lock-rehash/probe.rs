include!("../RE-001-node115-lock-registry/harness.rs");

// Retain the concrete bucket destructor as a separately comparable symbol.
#[used]
static DROP_ROW: unsafe fn(*mut (LockIdRef, String)) = std::ptr::drop_in_place;
