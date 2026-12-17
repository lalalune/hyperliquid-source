//! Both #115 lock profiles are built before the first access. The two
//! post-unlock paths consume a random draw without invoking the factory.
use super::{Access, Limits};
use crate::ip_semaphore::{Observer, Profile};
use node115_base::l1_map::L1Map;
use std::num::NonZeroUsize;

#[derive(Debug)]
pub(super) struct Profiles {
    write: Profile,
    read: Profile,
    enabled: bool,
}

impl Profiles {
    pub(super) fn new(
        name: &str,
        primary: Option<Limits>,
        secondary: Option<Limits>,
        enabled: bool,
    ) -> Self {
        // 0x5649b06 passes copies to write. 0x5649b60 moves the originals.
        Self {
            write: factory(name, Access::Write, primary.clone(), secondary.clone()),
            read: factory(name, Access::Read, primary, secondary),
            enabled,
        }
    }

    pub(super) fn without_write_sampling(mut self) -> Self {
        self.write = self.write.without_sampling();
        self
    }

    pub(super) fn finish(&self, access: Access, draw: impl FnOnce(NonZeroUsize) -> bool) {
        let profile = match access {
            Access::Read => &self.read,
            Access::Write => &self.write,
        };
        profile.finish_sample(self.enabled, draw, ());
    }
}

impl Profile {
    // 0x4784750 takes ownership of the acquisition history and factory.
    // The old site table is dropped even if it already contains observers.
    #[inline(never)]
    fn without_sampling(self) -> Self {
        let acquire = self.acquire.into_inner().without_sampling();
        let compute = self.compute;
        Self {
            acquire: parking_lot::Mutex::new(acquire),
            sites: Default::default(),
            compute: Box::new(move |action| compute(action).without_sampling()),
            sample_timing: false,
        }
    }
}

// 0x476b250 receives the pointer and length separately. L1Map::get would
// pass a reference to the pair. Borrow the query as str in both backings.
fn threshold<'a>(limits: &'a Limits, key: &str) -> Option<&'a f64> {
    match limits {
        L1Map::Small(rows) => {
            let index = rows.binary_search_by(|(k, _)| (*k).cmp(key)).ok()?;
            Some(&rows.get(index)?.1)
        }
        L1Map::Large(tree) => tree.get(key),
    }
}

// The name is borrowed by the acquire formatter, then copied for the
// 96-byte capture. The action is consumed on every call through 0x64965c8.
#[inline(never)]
pub(super) fn factory(
    name: &str,
    access: Access,
    primary: Option<Limits>,
    secondary: Option<Limits>,
) -> Profile {
    let mut acquire = Observer::new(
        false,
        &format!("profiled_rw_lock/{name}/acquire_{access}_all"),
        0.025,
    )
    .with_sampling();
    if access == Access::Write {
        acquire = acquire.with_secondary(0.25);
    }
    let name = name.to_owned();
    let compute = move |action: String| {
        let key = format!("compute_{access}/{action}");
        let primary = primary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(0.02);
        let default = match access {
            Access::Read => 0.5,
            Access::Write => 0.25,
        };
        let secondary = secondary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(default);
        Observer::new(false, &format!("profiled_rw_lock/{name}/{key}"), primary).sampled(secondary)
    };
    Profile::new(acquire, Box::new(compute))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rw_lock::{APPLY_BLOCK, ProfiledRwLock, ReadSite, Rules};
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{align_of_val, offset_of, size_of_val};

    #[test]
    fn write_conversion_preserves_thresholds_and_resets_only_write_sites() {
        use node115_base::lock_id::CodeLocation;

        for enabled in [false, true] {
            let key = CodeLocation {
                fln: "example",
                line: 42,
            };
            let primary = Limits::Large(BTreeMap::from([(APPLY_BLOCK, 0.05)]));
            let lock = ProfiledRwLock::with_thresholds("gate", (), Some(primary), None, enabled);
            for profile in [&lock.profiles.write, &lock.profiles.read] {
                profile
                    .sites
                    .lock()
                    .insert(key, (profile.compute)("old".into()));
            }
            lock.profiles.write.acquire.lock().day.count = 17;
            let lock = lock.without_write_sampling();
            let profiles = lock.profiles;
            assert_eq!(profiles.enabled, enabled);
            assert!(profiles.read.sample_timing);
            assert!(profiles.read.acquire.lock().is_sampled_lock());
            assert!(profiles.read.sites.lock()[&key].is_sampled_lock());

            let write = profiles.write;
            assert!(!write.sample_timing);
            assert_eq!(write.sites.lock().capacity(), 0);
            let acquire = write.acquire.lock();
            assert!(!acquire.is_sampled_lock());
            assert_eq!(acquire.day.count, 17);
            assert_eq!(acquire.secondary, Some(0.25));
            assert_eq!(size_of_val(&*write.compute), 16);
            for (action, limit) in [("", 0.02), ("spawn_slow_abci_driver_apply_block", 0.05)] {
                let obs = (write.compute)(action.into());
                assert_eq!(
                    obs.name,
                    format!("profiled_rw_lock/gate/compute_write/{action}")
                );
                assert_eq!(obs.primary_input, limit);
                assert_eq!(obs.secondary, Some(0.25));
                assert!(!obs.is_sampled_lock());
            }
            profiles.read.finish_sample(enabled, |_| true, ());
            write.finish_sample(true, |_| panic!("converted write sampled"), ());
        }
    }

    #[test]
    fn capture_and_profile_layout_and_acquisition_flags() {
        assert_eq!(size_of::<Profile>(), 0x2a8);
        assert_eq!(offset_of!(Profile, compute), 0);
        assert_eq!(offset_of!(Profile, acquire), 0x10);
        assert_eq!(offset_of!(Profile, sites), 0x278);
        assert_eq!(offset_of!(Profile, sample_timing), 0x2a0);
        for name in ["", "α/β", "a\0b"] {
            let lock = ProfiledRwLock::new(name.to_owned(), ());
            assert!(lock.profiles.enabled);
            for (profile, access) in [
                (&lock.profiles.write, Access::Write),
                (&lock.profiles.read, Access::Read),
            ] {
                assert_eq!(size_of_val(&*profile.compute), 96);
                assert_eq!(align_of_val(&*profile.compute), 8);
                assert!(profile.sample_timing);
                let acquire = profile.acquire.lock();
                let rules = Rules::new(name.into(), access, None, None);
                assert_eq!(acquire.name, rules.acquire().name);
                assert_eq!(acquire.primary_input, 0.025);
                assert_eq!(acquire.secondary, rules.acquire().secondary);
                assert!(acquire.is_sampled_lock());
                assert_eq!(profile.sites.lock().capacity(), 0);
            }
        }
    }

    #[test]
    fn both_profiles_own_their_maps_and_consume_fresh_action_names() {
        let primary = Limits::Large(BTreeMap::from([
            (APPLY_BLOCK, 0.05),
            ("compute_read/α", 0.8),
        ]));
        let mut rows = VecDeque::with_capacity(4);
        rows.push_front(("compute_read/", 0.125));
        rows.extend([
            ("compute_read/α", 0.75),
            (APPLY_BLOCK, 0.35),
            ("compute_write/β", 0.9),
        ]);
        assert!(!rows.as_slices().1.is_empty());
        let secondary = Limits::Small(rows);
        let name = "node_slow_abci_engine";
        let lock = ProfiledRwLock::with_thresholds(
            name,
            (),
            Some(primary.clone()),
            Some(secondary.clone()),
            false,
        );
        for (profile, access) in [
            (&lock.profiles.write, Access::Write),
            (&lock.profiles.read, Access::Read),
        ] {
            let rules = Rules::new(
                name.into(),
                access,
                Some(primary.clone()),
                Some(secondary.clone()),
            );
            for action in [
                "spawn_slow_abci_driver_apply_block",
                "",
                "β",
                "α",
                "α\0",
                APPLY_BLOCK,
                "spawn_slow_abci_driver_apply_block",
            ] {
                let expected = rules.compute(action);
                let mut observed = (profile.compute)(action.into());
                assert_eq!(observed.name, expected.name);
                assert_eq!(observed.primary_input, expected.primary);
                assert_eq!(observed.secondary, expected.secondary);
                assert!(observed.is_sampled_lock());
                observed.name.clear();
                assert_eq!((profile.compute)(action.into()).name, expected.name);
            }
        }
    }

    #[test]
    fn wrapped_search_uses_both_slices_and_compares_the_whole_key() {
        let mut rows = VecDeque::with_capacity(4);
        rows.push_front(("compute_read/b", 0.3));
        rows.push_front(("compute_read/a", 0.2));
        rows.extend([("compute_read/d", 0.4), ("compute_read/e", 0.5)]);
        assert_eq!(rows.as_slices().0.len(), 2);
        let profile = factory("peers", Access::Read, Some(Limits::Small(rows)), None);
        for (action, primary) in [
            ("", 0.02),
            ("a", 0.2),
            ("b", 0.3),
            ("c", 0.02),
            ("d", 0.4),
            ("e", 0.5),
            ("e/", 0.02),
        ] {
            let observed = (profile.compute)(action.to_owned());
            assert_eq!(observed.primary_input, primary);
            assert_eq!(observed.secondary, Some(0.5));
        }
    }

    #[test]
    fn global_enable_and_per_access_flags_gate_a_single_discarded_draw() {
        let mut profiles = Profiles::new("peers", None, None, false);
        profiles.finish(Access::Write, |_| panic!("disabled lock sampled"));
        profiles.finish(Access::Read, |_| panic!("disabled lock sampled"));
        profiles.enabled = true;
        profiles.read.sample_timing = false;
        profiles.finish(Access::Read, |_| panic!("disabled profile sampled"));
        let mut draws = Vec::new();
        profiles.finish(Access::Write, |n| {
            draws.push(n.get());
            true
        });
        profiles.read.sample_timing = true;
        profiles.write.sample_timing = false;
        profiles.finish(Access::Write, |_| panic!("disabled profile sampled"));
        profiles.finish(Access::Read, |n| {
            draws.push(n.get());
            false
        });
        assert_eq!(draws, [50, 50]);
    }

    #[test]
    fn completed_callbacks_leave_acquisition_and_action_profiles_idle() {
        let lock = ProfiledRwLock::new("peers", 1);
        lock.compute_write(|v| *v += 1);
        assert_eq!(lock.compute_read(ReadSite::Named("a"), |v| *v), 2);
        for profile in [&lock.profiles.write, &lock.profiles.read] {
            assert_eq!(profile.sites.lock().capacity(), 0);
            assert_eq!(profile.acquire.lock().day.calls, 0);
        }
    }
}
