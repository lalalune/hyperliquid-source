use node115_abci::state::{StartupVersionError, validate_startup_hardfork};
use std::cell::Cell;

#[test]
fn startup_version_handoff() {
    let calls = Cell::new(0);
    let read_error = validate_startup_hardfork(
        0,
        255,
        || Err::<u64, _>("read"),
        |_, _, _| panic!("resolution after metadata failure"),
    )
    .unwrap_err();
    assert_eq!(read_error, StartupVersionError::Metadata("read"));
    println!("read-error {read_error}");
    let lookup_error = validate_startup_hardfork(
        0,
        255,
        || Ok(0),
        |_, selector, flag| {
            assert_eq!((selector, flag), (255, 0));
            Err("resolve")
        },
    )
    .unwrap_err();
    assert_eq!(
        lookup_error,
        StartupVersionError::ExpectedVersion("resolve")
    );
    println!("resolve-error {lookup_error}");

    for (state, expected) in [(0, 0), (u64::MAX, u64::MAX), (0, u64::MAX), (1 << 63, 0)] {
        let outcome = validate_startup_hardfork(
            state,
            0,
            || Ok::<_, &str>(expected),
            |word, selector, flag| {
                calls.set(calls.get() + 1);
                assert_eq!((selector, flag), (0, 0));
                Ok(*word)
            },
        );
        match outcome {
            Ok(()) => {
                assert_eq!(state, expected);
                println!("version {state} {expected} ok");
            }
            Err(StartupVersionError::Mismatch(error)) => {
                assert_ne!(state, expected);
                assert_eq!(
                    (error.state_version, error.expected_version),
                    (state, expected)
                );
                println!(
                    "version {state} {expected} {}",
                    StartupVersionError::<&str>::Mismatch(error)
                );
            }
            Err(other) => panic!("{other}"),
        }
    }
    assert_eq!(calls.get(), 4);
}
