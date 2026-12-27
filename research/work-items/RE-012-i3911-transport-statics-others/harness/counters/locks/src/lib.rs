//! Profiled read/write lock (net_utils/src/rw_lock.rs): one side's profile 0x47721f0 and its compute-observer closure 0x4772530.
use base::{l1_map::L1Map, observer::Observer};
use node115_base::lock_id::CodeLocation;
use parking_lot::Mutex;
use std::{collections::HashMap, fmt, hash::{BuildHasherDefault, DefaultHasher}};

/// `keep` in the crate root is a second user of the constructor, so its unit exports it and it returns its result pointer in `rax`.
mod profiles {
    use super::*;
    pub type Limits = L1Map<&'static str, f64>;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Access { Read, Write }
    impl fmt::Display for Access {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let name = match self { Self::Read => "read", Self::Write => "write" };
            write!(f, "{name}")
        }
    }
    type Sites = HashMap<CodeLocation, Observer, BuildHasherDefault<DefaultHasher>>;
    type Compute = Box<dyn Fn(String) -> Observer + Send + Sync>;
    pub struct Profile { acquire: Mutex<Observer>, sites: Mutex<Sites>, compute: Compute, sample_timing: bool }
    impl Profile {
        #[inline]
        fn new(acquire: Observer, compute: Compute) -> Self { Self { acquire: Mutex::new(acquire), sites: Mutex::default(), compute, sample_timing: true } }
    }
    /// The override for `key`, or `default` without a map or without an entry.
    #[inline]
    fn limit(limits: &Option<Limits>, key: &str, default: f64) -> f64 {
        match limits {
            Some(limits) => limits.get(key).copied().unwrap_or(default),
            None => default,
        }
    }
    #[inline(never)]
    pub fn factory(name: &str, access: Access, primary: Option<Limits>, secondary: Option<Limits>) -> Profile {
        let mut acquire = Observer::new(false, 0.025, &format!("profiled_rw_lock/{name}/acquire_{access}_all")).with_sampling();
        if access == Access::Write {
            acquire = acquire.with_secondary(0.25);
        }
        let name = name.to_owned();
        let compute = move |action: String| {
            let key = format!("compute_{access}/{action}");
            let first = limit(&primary, &key, 0.02);
            let default = match access { Access::Read => 0.5, Access::Write => 0.25 };
            let second = limit(&secondary, &key, default);
            let label = format!("profiled_rw_lock/{name}/{key}");
            Observer::new(false, first, &label).sampled(second)
        };
        Profile::new(acquire, Box::new(compute))
    }
    /// Both sides of one lock. The write side gets copies of the limits, the read side the originals (0x5649b06, 0x5649b60).
    pub struct Profiles { write: Profile, read: Profile, enabled: bool }
    impl Profiles {
        #[inline(never)]
        pub fn new(name: &str, primary: Option<Limits>, secondary: Option<Limits>, enabled: bool) -> Self {
            Self { write: factory(name, Access::Write, primary.clone(), secondary.clone()), read: factory(name, Access::Read, primary, secondary), enabled }
        }
        #[inline(never)]
        pub fn first_use(&self, at: CodeLocation, action: String) {
            let side = if self.enabled { &self.write } else { &self.read };
            side.sites.lock().entry(at).or_insert_with(|| (side.compute)(action));
            std::hint::black_box((&side.acquire, side.sample_timing));
        }
    }
}
pub fn keep() { std::hint::black_box([profiles::factory as *const (), profiles::Profiles::new as *const (), profiles::Profiles::first_use as *const ()]); }
