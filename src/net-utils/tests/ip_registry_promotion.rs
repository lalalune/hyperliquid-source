//! Exercise the typed IP registry that reaches #115 0x4765e70 on a miss at 64 entries.
#![cfg(feature = "tokio-permits")]

use net_utils::IpSemaphore;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::sync::TryAcquireError;

#[test]
fn promotion_preserves_each_live_owner_and_refunds_failed_requests() {
    let gate = IpSemaphore::new("promotion", 130, 1);
    // Interleave v4 with v4-mapped v6. They must remain distinct keys.
    let mut held = Vec::new();
    for host in (1..=32).rev() {
        let v4 = Ipv4Addr::new(192, 0, 2, host);
        for key in [IpAddr::V6(v4.to_ipv6_mapped()), IpAddr::V4(v4)] {
            held.push((key, gate.try_acquire_owned(&key).unwrap()));
        }
    }
    let full = held[0].0;
    assert!(matches!(
        gate.try_acquire_owned(&full),
        Err(TryAcquireError::NoPermits)
    ));
    assert_eq!(gate.global_available(), 66);

    // Keep every original owner live across the 65th insertion and later splits.
    for host in 33..=96 {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, host));
        held.push((ip, gate.try_acquire_owned(&ip).unwrap()));
    }
    for (ip, (global, local)) in held {
        let available = gate.global_available();
        assert!(matches!(
            gate.try_acquire_owned(&ip),
            Err(TryAcquireError::NoPermits)
        ));
        assert_eq!(gate.global_available(), available);
        let owner = Arc::clone(local.semaphore());
        drop(local);
        let (next_global, next_local) = gate.try_acquire_owned(&ip).unwrap();
        assert!(Arc::ptr_eq(&owner, next_local.semaphore()));
        assert!(Arc::ptr_eq(global.semaphore(), next_global.semaphore()));
    }
    assert_eq!(gate.global_available(), 130);
}
