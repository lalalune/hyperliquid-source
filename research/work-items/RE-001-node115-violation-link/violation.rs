use identity::Key;
use node115_base::lock_id::diagnostic::LockOrderingViolation;
use std::{fmt::Debug, hint::black_box};
fn main() {
    black_box(<&LockOrderingViolation<Key> as Debug>::fmt as *const ());
}
