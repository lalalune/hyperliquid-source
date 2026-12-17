// SPDX-License-Identifier: MIT
// Independently authored normal-return projection, not native layout or I/O.
#![forbid(unsafe_code)]
mod latest { include!(env!("W21_LATEST_SOURCE")); }
mod existing { include!(env!("W21_EQUALITY_SOURCE")); }

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Cache(u64),
    Decode(u64),
    Version { state: u64, metadata: u64 },
}

// The supplied boundaries substitute for target 0x50db530 and 0x50d9c50.
// The chain byte is passed to decoding; it is not the version operand.
fn metadata_gate<C>(
    chain: u8,
    state_version: u64,
    acquire: impl FnOnce() -> Result<C, u64>,
    decode: impl FnOnce(C, u8, bool) -> Result<u64, u64>,
) -> Result<(), Failure> {
    let cache = acquire().map_err(Failure::Cache)?;
    let metadata = decode(cache, chain, false).map_err(Failure::Decode)?;
    existing::validate_hardfork_version(state_version, metadata)
        .map_err(|e| Failure::Version { state: e.state_version, metadata: e.expected_version })
}

// Models the selected completed mode-2 arm: the continuation cannot observe
// the restored state until the metadata check succeeds. Pending is a separate
// upstream boundary; no claim is made about polling or exception cleanup.
fn completed_startup<T, R>(
    state: T,
    version: impl FnOnce(&T) -> u64,
    chain: u8,
    acquire: impl FnOnce() -> Result<Vec<u8>, u64>,
    decode: impl FnOnce(Vec<u8>, u8, bool) -> Result<u64, u64>,
    handoff: impl FnOnce(T) -> R,
) -> Result<R, Failure> {
    metadata_gate(chain, version(&state), acquire, decode)?;
    Ok(handoff(state))
}

#[test]
fn successful_startup_preserves_state_and_orders_boundaries() {
    use std::cell::RefCell;
    let events = RefCell::new(Vec::new());
    let state = (0x8000_0000_0000_0001, vec![8, 4, 2]);
    let output = completed_startup(state, |s| s.0, 3,
        || { events.borrow_mut().push("cache"); Ok(vec![19, 21]) },
        |bytes, chain, flag| {
            events.borrow_mut().push("decode");
            assert_eq!(bytes, [19, 21]); assert_eq!(chain, 3); assert!(!flag);
            Ok(0x8000_0000_0000_0001)
        },
        |s| { events.borrow_mut().push("handoff"); s });
    assert_eq!(output, Ok((0x8000_0000_0000_0001, vec![8, 4, 2])));
    assert_eq!(*events.borrow(), ["cache", "decode", "handoff"]);
}

#[test]
fn cache_failure_skips_decoder_and_handoff() {
    for error in [1, 2, 0x8000_0000_0000_0000, u64::MAX] {
        assert_eq!(completed_startup(9, |s| *s, 3,
            || Err(error), |_, _, _| panic!("decoder reached"),
            |_| panic!("handoff reached")), Err::<(), _>(Failure::Cache(error)));
    }
}

#[test]
fn decoder_failure_skips_comparison_and_handoff() {
    for state in [0, 7, u64::MAX] {
        assert_eq!(completed_startup(state, |s| *s, 2,
            || Ok(Vec::new()), |_, _, _| Err(0x1234),
            |_| panic!("handoff reached")), Err::<(), _>(Failure::Decode(0x1234)));
    }
}

#[test]
fn equality_is_full_width_and_preserves_operand_roles() {
    let versions = [0, 1, 2, 255, 256, u32::MAX as u64,
        (u32::MAX as u64)+1, (1u64<<63)-1, 1u64<<63, u64::MAX];
    for state in versions {
        for metadata in versions {
            let result = completed_startup(state, |s| *s, 3,
                || Ok(Vec::new()), |_, _, _| Ok(metadata), |s| { assert_eq!(state, metadata, "mismatch reached handoff"); s });
            if state == metadata { assert_eq!(result, Ok(state)); }
            else { assert_eq!(result, Err(Failure::Version { state, metadata })); }
        }
    }
}

#[test]
fn all_chain_bytes_are_forwarded_without_becoming_versions() {
    for chain in 0..=255u8 {
        assert_eq!(metadata_gate(chain, 0x100000000, || Ok(17), |cache, c, flag| {
            assert_eq!(cache, 17); assert_eq!(c, chain); assert!(!flag);
            Ok(0x100000000)
        }), Ok(()));
    }
}


#[test]
fn latest_helper_agrees_with_complete_version_matrix() {
    let versions = [0, 1, 2, 255, 256, u32::MAX as u64,
        (u32::MAX as u64)+1, (1u64<<63)-1, 1u64<<63, u64::MAX];
    for state in versions {
        for expected in versions {
            let actual = latest::validate_startup_hardfork(state, 3,
                || Ok::<_, u64>(expected), |m, chain, flag| {
                    assert_eq!(chain, 3); assert_eq!(flag, 0); Ok(*m)
                });
            if state == expected { assert_eq!(actual, Ok(())); }
            else { assert_eq!(actual, Err(latest::StartupVersionError::Mismatch(
                latest::HardforkVersionError { state_version: state, expected_version: expected })));
            }
        }
    }
}

#[test]
fn latest_metadata_is_released_before_completed_handoff() {
    use std::{cell::RefCell, rc::Rc};
    struct Metadata(Rc<RefCell<Vec<&'static str>>>);
    impl Drop for Metadata {
        fn drop(&mut self) { self.0.borrow_mut().push("drop"); }
    }
    for scenario in 0..4 {
        let trace = Rc::new(RefCell::new(Vec::new()));
        let result = latest::validate_startup_hardfork(9, 2,
            || {
                trace.borrow_mut().push("cache");
                if scenario == 0 { Err(41u64) } else { Ok(Metadata(trace.clone())) }
            },
            |metadata, chain, flag| {
                assert!(Rc::ptr_eq(&metadata.0, &trace));
                assert_eq!((chain, flag), (2, 0));
                trace.borrow_mut().push("decode");
                if scenario == 1 { Err(42) }
                else if scenario == 2 { Ok(8) } else { Ok(9) }
            });
        // Selected normal caller branch: only zero/success can release state.
        if result.is_ok() { trace.borrow_mut().push("handoff"); }
        match scenario {
            0 => {
                assert_eq!(result, Err(latest::StartupVersionError::Metadata(41)));
                assert_eq!(*trace.borrow(), ["cache"]);
            }
            1 => {
                assert_eq!(result, Err(latest::StartupVersionError::ExpectedVersion(42)));
                assert_eq!(*trace.borrow(), ["cache", "decode", "drop"]);
            }
            2 => {
                assert_eq!(result, Err(latest::StartupVersionError::Mismatch(
                    latest::HardforkVersionError { state_version: 9, expected_version: 8 })));
                assert_eq!(*trace.borrow(), ["cache", "decode", "drop"]);
            }
            _ => {
                assert_eq!(result, Ok(()));
                assert_eq!(*trace.borrow(), ["cache", "decode", "drop", "handoff"]);
            }
        }
    }
}
