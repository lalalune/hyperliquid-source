use node_runtime::{
    Chain,
    home_node::{HomeNodeCheck, HomeNodeState},
    net_utils::rw_lock::ProfiledRwLock,
};
use std::{
    cell::Cell,
    future::poll_fn,
    net::Ipv4Addr,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 31);
const KEY: [u8; 20] = [
    0x5a, 0xc9, 0x9d, 0xf6, 0x45, 0xf3, 0x41, 0x48, 0x76, 0xc8, 0x16, 0xca, 0xa1, 0x8b, 0x2d, 0x23,
    0x40, 0x24, 0xb4, 0x87,
];

#[test]
fn launch_checks_resolved_signers_before_the_home_ip() {
    let mut snapshot = HomeNodeState::new(Chain::Mainnet);
    snapshot.signers.insert(KEY, [7; 20]);
    let state = ProfiledRwLock::new("test", snapshot);
    assert!(HomeNodeCheck::prepare(&state, Some([7; 20]), None).is_none());
    assert!(HomeNodeCheck::prepare(&state, Some(KEY), Some(IP)).is_some());
    state.write().chain = Chain::Testnet;
    assert!(HomeNodeCheck::prepare(&state, Some([7; 20]), Some(IP)).is_some());
    assert_eq!(state.read_count(), 3);
    state.write().chain = Chain::Local;
    HomeNodeCheck::prepare(&state, None, Some(IP))
        .unwrap()
        .check();
    assert_eq!(state.read_count(), 4);
}

#[test]
#[should_panic(expected = "invalid chain")]
fn local_signer_is_invalid_even_before_the_ip_check() {
    let state = ProfiledRwLock::new("test", HomeNodeState::new(Chain::Local));
    HomeNodeCheck::prepare(&state, Some([7; 20]), None);
}

#[test]
#[should_panic(expected = "Could not get home public ip")]
fn missing_ip_without_signer() {
    let state = ProfiledRwLock::new("test", HomeNodeState::new(Chain::Local));
    HomeNodeCheck::prepare(&state, None, None);
}

#[test]
#[should_panic(expected = "CONFIGURATION ERROR Home node is disabled: 192.0.2.31")]
fn ip_precedes_identity() {
    let mut snapshot = HomeNodeState::new(Chain::Sandbox);
    snapshot.signers.insert(KEY, [7; 20]);
    snapshot.disabled_keys.insert(KEY);
    snapshot.disabled_ips.insert(IP);
    let state = ProfiledRwLock::new("test", snapshot);
    HomeNodeCheck::prepare(&state, Some([7; 20]), Some(IP))
        .unwrap()
        .check();
}

#[test]
#[should_panic(
    expected = "CONFIGURATION ERROR Home node is disabled: 0x0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0aff"
)]
fn one_read_per_round_and_no_guard_across_the_sleep() {
    let mut snapshot = HomeNodeState::new(Chain::Testnet);
    for n in 0..70 {
        snapshot.signers.insert([n; 20], [10; 20]);
    }
    assert!(snapshot.signers.is_large());
    snapshot.disabled_keys.extend([[0; 20], [3; 20], [72; 20]]);
    let mut signer = [10; 20];
    signer[19] = 255;
    let state = ProfiledRwLock::new("test", snapshot);
    let worker = HomeNodeCheck::prepare(&state, Some(signer), Some(IP)).unwrap();
    let ready = Cell::new(false);
    let mut run = pin!(worker.run(|duration| {
        assert_eq!(duration, Duration::from_secs(10));
        poll_fn(|_| {
            if ready.get() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(state.read_count(), 1);
    assert!(run.as_mut().poll(&mut cx).is_pending());
    assert_eq!(state.read_count(), 2);
    state.write().signers.insert([3; 20], signer);
    assert!(run.as_mut().poll(&mut cx).is_pending());
    assert_eq!(state.read_count(), 2);
    ready.set(true);
    let _ = run.as_mut().poll(&mut cx);
}
