//! Compile-only roots for the profiled lock and action closure.
#![forbid(unsafe_code)]
mod ip_semaphore {
    use node115_base::lock_id::CodeLocation;
    extern crate observer;
    mod profile;
    pub(crate) use observer::Observer;
    pub(crate) use profile::Profile;

    include!("sample.rs");
}

mod rw_lock {
    use std::fmt;
    include!("access.rs");
    pub(super) type Limits = node115_base::l1_map::L1Map<&'static str, f64>;
    mod profiles;

    pub(super) fn retain() {
        std::hint::black_box(profiles::factory as *const ());
        std::hint::black_box(profiles::Profiles::new as *const ());
        std::hint::black_box(
            profiles::Profiles::finish
                as fn(&profiles::Profiles, Access, fn(std::num::NonZeroUsize) -> bool),
        );
    }
}

pub fn retain() {
    rw_lock::retain();
}
