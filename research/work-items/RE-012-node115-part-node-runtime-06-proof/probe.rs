#[path = "../../../src/node115-gossip-reload/reload_cache.rs"]
mod reload_cache;
use node115_gossip_reload::metadata_gate_opens;
use reload_cache::ReloadCache;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Owned(u8, bool);

impl Drop for Owned {
    fn drop(&mut self) {
        if self.1 {
            panic!("selected cleanup");
        }
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let old = [0, 1, 2];
    let new = [1, 3, 4];
    assert!(metadata_gate_opens(new, old));
    for (tag, fault) in [
        (0, "none"),
        (0, "payload"),
        (0, "carrier"),
        (2, "none"),
        (2, "carrier"),
    ] {
        let mut cache = ReloadCache {
            payload: Owned(1, fault == "payload"),
            metadata: old,
            carrier: Some(Owned(2, fault == "carrier")),
        };
        let parsed = if tag == 2 {
            Err(Owned(4, false))
        } else {
            Ok(Owned(3, false))
        };
        let unwind = catch_unwind(AssertUnwindSafe(|| cache.apply_parsed(new, parsed))).is_err();
        let carrier = cache.carrier.as_ref().map_or(0, |value| value.0);
        println!(
            "{tag} {fault} {unwind} {} {:?} {carrier}",
            cache.payload.0, cache.metadata
        );
    }
}
