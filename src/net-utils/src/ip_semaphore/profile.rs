//! Initial state shared by the IP registry mutex and each side of a profiled
//! read/write lock. Only the final flag is read on the observed sample paths.
use super::CodeLocation;
use super::observer::Observer;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    fmt,
    hash::{BuildHasherDefault, DefaultHasher},
};

// The empty table at 0x64965a8 has four words. The entry types and
// zero-sized hash builder are inferred. No hasher is called during admission.
type Sites = HashMap<CodeLocation, Observer, BuildHasherDefault<DefaultHasher>>;

// With the target compiler the non-null closure is stored first. Construction
// at 0x477242c writes both mutexes before publishing that pointer and table.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "only the final flag is read on these paths")
)]
pub(crate) struct Profile {
    pub(crate) acquire: Mutex<Observer>,
    pub(crate) sites: Mutex<Sites>,
    pub(crate) compute: Box<dyn Fn(String) -> Observer + Send + Sync>,
    pub(crate) sample_timing: bool,
}

impl Profile {
    #[cfg(feature = "profiled-lock")]
    #[inline]
    pub(crate) fn new(
        acquire: Observer,
        compute: Box<dyn Fn(String) -> Observer + Send + Sync>,
    ) -> Self {
        Self {
            acquire: Mutex::new(acquire),
            sites: Mutex::default(),
            compute,
            sample_timing: true,
        }
    }

    #[cfg(feature = "tokio-permits")]
    #[inline(always)]
    pub(super) fn compute(name: String) -> Box<dyn Fn(String) -> Observer + Send + Sync> {
        Box::new(move |action| {
            Observer::new(
                false,
                &format!("profiled_mutex/{name}/compute/{action}"),
                1.0,
            )
            .sampled(0.5)
        })
    }
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile").finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "tokio-permits"))]
mod tests {
    use super::*;
    use crate::ip_semaphore::{IpSemaphore, PerIp, SemaphoreError};
    use std::mem::{align_of_val, offset_of, size_of_val};

    #[test]
    fn factory_owns_a_string_and_repeated_calls_keep_the_captured_name() {
        assert_eq!(offset_of!(PerIp, profile) + 8, 0x78);
        assert_eq!(offset_of!(Profile, compute), 0);
        assert_eq!(offset_of!(Profile, acquire), 0x10);
        assert_eq!(offset_of!(Profile, sites), 0x278);
        assert_eq!(size_of::<Profile>(), 0x2a8);
        let sem = IpSemaphore::new("gossip_rpc_reserved_parent", 2, 2);
        let profile = &sem.0.per_ip_semaphore_map.profile;
        assert_eq!(size_of_val(&*profile.compute), 24);
        assert_eq!(align_of_val(&*profile.compute), 8);
        for action in ["", "α/β", "a\0b"] {
            let timing = (profile.compute)(action.to_owned());
            timing.check_initial(
                &format!("profiled_mutex/gossip_rpc_reserved_parent_ip_semaphore/compute/{action}"),
                0.5,
            );
        }
        assert!(profile.sites.lock().is_empty());
    }

    #[test]
    fn acquisition_and_failed_local_attempt_leave_both_observers_idle() {
        let sem = IpSemaphore::new("gossip_rpc", 16, 2);
        let ip = std::net::Ipv6Addr::LOCALHOST.into();
        let profile = &sem.0.per_ip_semaphore_map.profile;
        let acquire = profile.acquire.lock();
        let sites = profile.sites.lock();
        let label = "profiled_mutex/gossip_rpc_ip_semaphore/acquire_all";
        acquire.check_initial(label, 0.8);
        assert_eq!(sites.capacity(), 0);
        let a = sem.try_acquire(ip).unwrap();
        let b = sem.try_acquire(ip).unwrap();
        assert_eq!(
            sem.try_acquire(ip).unwrap_err(),
            SemaphoreError::IpExhausted
        );
        drop((a, b));
        acquire.check_initial(label, 0.8);
        assert_eq!(sites.capacity(), 0);
    }
}
