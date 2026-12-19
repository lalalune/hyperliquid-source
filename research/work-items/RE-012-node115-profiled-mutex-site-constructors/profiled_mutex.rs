
/// A profiled mutex named after its construction site (0x5ab20d0 and 0x5ab1ce0, reached from
/// node/consensus/rpc.rs:101 and :102). Appended to the ip_semaphore module of
/// RE-012-node115-ip-semaphore-constructor, whose Profile, LockSite and observer it reuses.
#[repr(C)]
pub struct ProfiledMutex<T> {
    state: Mutex<T>,
    lock: LockSite,
    profile: Profile,
}

impl<T> ProfiledMutex<T> {
    #[track_caller]
    pub fn new(value: T) -> Self {
        Self::named(value, super::observer::node115_site_name(code_location(Location::caller())))
    }

    #[track_caller]
    fn named(value: T, name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            state: Mutex::new(value),
            lock: LockSite::new(name.clone()),
            profile: Profile::new(
                Observer::create(
                    PROFILE_THRESHOLD,
                    &format!("profiled_mutex/{name}/acquire_all"),
                )
                .with_secondary(ACQUIRE_ALERT).alerting_on(),
                Box::new(move |action: String| {
                    let name = format!("profiled_mutex/{name}/compute/{action}");
                    Observer::create(PROFILE_THRESHOLD, &name).with_alert(COMPUTE_ALERT)
                }),
            ),
        }
    }
}
