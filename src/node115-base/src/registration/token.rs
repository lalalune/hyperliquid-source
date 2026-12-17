// Registration at 0x1560e30 and 0x1560ab0, release at 0x1570bf0.

#[inline(always)]
fn key(group: &str, name: &str) -> String {
    format!("{group}::{name}")
}

/// Dropping the token unregisters its actual name, including any suffix.
#[derive(Debug)]
pub struct Registration {
    group: &'static str,
    name: String,
    renamed: bool,
}

impl Registration {
    /// Register without retry at 0x1560e30.
    ///
    /// # Panics
    /// The name is already held in this group.
    #[must_use]
    pub fn strict(group: &'static str, name: &str) -> Self {
        assert!(
            names().insert(key(group, name)),
            "Singleton already created: {name}"
        );
        Self {
            group,
            name: name.to_owned(),
            renamed: false,
        }
    }

    /// At 0x1560ab0 the first collision releases the lock, generates a suffix
    /// and retries exactly once. No suffix is requested on the fast path.
    ///
    /// # Panics
    /// The suffixed name is also in use.
    #[must_use]
    pub fn with_fallback<F: FnOnce() -> u64>(group: &'static str, name: &str, suffix: F) -> Self {
        if names().insert(key(group, name)) {
            return Self {
                name: name.to_owned(),
                group,
                renamed: false,
            };
        }
        let name = format!("{name}_{}", suffix());
        assert!(
            names().insert(key(group, &name)),
            "SingletonSet could not register {group}::{name}"
        );
        Self {
            name,
            group,
            renamed: true,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn renamed(&self) -> bool {
        self.renamed
    }
}

impl Drop for Registration {
    #[inline(never)]
    fn drop(&mut self) {
        let key = key(self.group, &self.name);
        if !names().remove(&key) {
            panic!("Singleton never created: {key}")
        }
    }
}

#[cfg(test)]
mod token_tests {
    use super::Registration;
    use std::panic::catch_unwind;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn concurrent_claims_hold_one_unsuffixed_name_until_release() {
        let barrier = Barrier::new(4);
        let winners = thread::scope(|scope| {
            let workers: Vec<_> = (0..4_u64)
                .map(|index| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let name = Registration::with_fallback("claims", "stream", || index);
                        barrier.wait();
                        if name.renamed() {
                            assert_eq!(name.name(), format!("stream_{index}"));
                            false
                        } else {
                            assert_eq!(name.name(), "stream");
                            true
                        }
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|&won| won)
                .count()
        });
        assert_eq!(winners, 1);
        drop(Registration::strict("claims", "stream"));
    }

    #[test]
    fn key_is_a_joined_string_and_suffix_runs_after_unlock() {
        let original = Registration::strict("one::two", "three");
        assert!(catch_unwind(|| Registration::strict("one", "two::three")).is_err());
        let second = Registration::with_fallback("one", "two::three", || {
            drop(Registration::strict("other_group", "tmp"));
            u64::MAX
        });
        assert_eq!(second.name(), "two::three_18446744073709551615");
        drop(original);
        drop(Registration::strict("one", "two::three"));
    }
}
