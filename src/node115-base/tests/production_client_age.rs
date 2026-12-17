use node115_base::production::{ClientRestart, client_age_restart};

#[test]
fn grace_and_staleness_have_opposite_equality_rules() {
    for (count, seconds) in [
        (0, 1800.0_f64),
        (1, 3600.0),
        (2, 5400.0),
        (3, 5400.0),
        (u64::MAX, 5400.0),
    ] {
        assert_eq!(
            client_age_restart(seconds.next_down(), count, |_| -> Result<f64, ()> {
                panic!("sample during grace period")
            }),
            None
        );
        for age in [seconds.next_down(), seconds, f64::NAN] {
            assert_eq!(
                client_age_restart(seconds, count, |_| Ok::<_, ()>(age)),
                None
            );
        }
        let stale = client_age_restart(seconds, count, |path| {
            assert_eq!(path, "/tmp/zip_and_upload_ren");
            Ok::<_, ()>(seconds.next_up())
        });
        assert_eq!(stale, Some(ClientRestart::Stale));
        assert_eq!(stale.unwrap() as u8, 1);
    }
}

#[test]
fn unavailable_age_uses_the_other_start_argument() {
    let reason = client_age_restart(1801.0, 0, |_| Err(()));
    assert_eq!(reason, Some(ClientRestart::AgeError));
    assert_eq!(reason.unwrap() as u8, 2);
}
