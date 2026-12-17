#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Observer {
    secondary: Option<f64>,
    state: [std::mem::MaybeUninit<u8>; 588],
    scaled: bool,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn observe(mode: usize, name: &str, seconds: f64) -> Observer;
}
pub fn factory(name: String) -> Box<dyn Fn(String) -> Observer> {
    Box::new(move |key| {
        let path = format!("profiled_mutex/{name}/compute/{key}");
        let mut o = unsafe { observe(0, &path, 1.) };
        o.secondary = Some(0.5);
        o.scaled = true;
        o
    })
}
const _: () = {
    assert!(size_of::<Observer>() == 608);
    assert!(std::mem::offset_of!(Observer, scaled) == 0x25c);
};

// Only the observer boundary is substituted in tests. The mode is zero
// at both call sites. Its full source type is unknown.
pub fn admission(pool: &str) -> (Observer, Box<dyn Fn(String) -> Observer>) {
    let name = format!("{pool}_ip_semaphore");
    let path = format!("profiled_mutex/{name}/acquire_all");
    let mut all = unsafe { observe(0, &path, 1.) };
    all.secondary = Some(0.8);
    all.scaled = true;
    (all, factory(name))
}

#[cfg(test)]
thread_local! {
    static CALLS:std::cell::RefCell<Vec<String>>=const {std::cell::RefCell::new(Vec::new())};
}
#[cfg(test)]
unsafe fn observe(mode: usize, name: &str, seconds: f64) -> Observer {
    assert_eq!((mode, seconds), (0, 1.));
    CALLS.with_borrow_mut(|calls| calls.push(name.to_owned()));
    Observer {
        secondary: None,
        state: [std::mem::MaybeUninit::uninit(); 588],
        scaled: false,
    }
}

#[test]
fn pool_calls() {
    for pool in ["consensus_rpc", "gossip_rpc", "gossip_rpc_reserved_parent"] {
        let (all, compute) = admission(pool);
        assert_eq!(all.secondary, Some(0.8));
        assert!(all.scaled);
        let mut expected = vec![format!("profiled_mutex/{pool}_ip_semaphore/acquire_all")];
        for key in ["", "a/b", "λ"] {
            let o = compute(key.to_owned());
            assert_eq!(o.secondary, Some(0.5));
            assert!(o.scaled);
            expected.push(format!("profiled_mutex/{pool}_ip_semaphore/compute/{key}"));
        }
        let once: Box<dyn FnOnce(String) -> Observer> = compute;
        let o = once("last".to_owned());
        assert_eq!(o.secondary, Some(0.5));
        assert!(o.scaled);
        expected.push(format!("profiled_mutex/{pool}_ip_semaphore/compute/last"));
        assert_eq!(CALLS.take(), expected);
    }
}
