#![forbid(unsafe_code)]
use rate::lock_id::LockId;
use std::{hint::black_box, mem::offset_of, sync::OnceLock};

// Only the prefix before the payload mutex at +72 is accessed by admission.
#[repr(C)]
struct Prefix {
    initializer: fn(),
    name: &'static str,
    id: OnceLock<LockId>,
}

#[repr(C)]
struct Log {
    first: Option<String>,
    second: Option<String>,
    third: Option<String>,
    options: [u8; 8],
}

#[repr(C)]
struct Critical<'a> {
    first: Option<String>,
    second: Option<String>,
    role: &'a &'a str,
    chain: &'a u8,
    address: &'a String,
    host: &'a String,
}

const _: () = {
    assert!(size_of::<Prefix>() == 72);
    assert!(offset_of!(Prefix, name) == 8 && offset_of!(Prefix, id) == 24);
    assert!(size_of::<Log>() == 80 && offset_of!(Log, options) == 72);
    assert!(size_of::<Critical>() == 80 && offset_of!(Critical, role) == 48);
};

// Keep the operation opaque. Only admission, rejection and input cleanup
// are compared here. The two called operations have different side effects.
#[inline(never)]
fn operation<T>(context: (T, &Prefix)) {
    black_box(context);
}

#[track_caller]
#[inline(never)]
fn scope<T>(id: &LockId, context: (T, &Prefix), allowed: bool) -> bool {
    id.worker_scope(
        #[inline(never)]
        move || operation(context),
        allowed,
        || rayon_core::current_thread_index().is_some(),
    );
    // Both normal exits return zero. Keep the ABI return visible to the caller.
    black_box(false)
}

#[inline(never)]
fn run<T>(owner: &Prefix, data: T) -> bool {
    let cell = &owner.id;
    let name = owner.name;
    let id = cell.get_or_init(move || {
        let mut id = LockId::new(name.to_owned());
        id.deadlock_detection = true;
        id
    });
    if id.is_held() {
        eprintln!("lazy mutex: {}", owner.name);
        return true;
    }
    scope(id, (data, owner), true)
}

fn main() {
    rate::retain();
    black_box(run::<Log> as *const ());
    black_box(run::<Critical> as *const ());
    black_box(scope::<Log> as *const ());
    black_box(scope::<Critical> as *const ());
    black_box(std::ptr::drop_in_place::<Log> as *const ());
    black_box(std::ptr::drop_in_place::<Critical> as *const ());
    black_box(LockId::is_held as *const ());
}
