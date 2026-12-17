use node115_spot_mark_codec::{DurationError, DurationField::*, PriceErrorDuration, PriceKey};

#[test]
fn empty_omission_and_bad_bounds() {
    let mut out = vec![1];
    assert_eq!(Pxdg.append_ring(&mut out, &[], 0, 0, true), Ok(false));
    assert_eq!(Mpcg.append_ring(&mut out, &[], 0, 0, true), Ok(true));
    for (head, len) in [(1, 0), (0, 1), (usize::MAX, usize::MAX)] {
        assert_eq!(
            Mpcg.append_ring(&mut out, &[], head, len, false),
            Err(DurationError::InvalidRing)
        );
    }
    assert_eq!(out, b"\x01\xa4mpcg\x90");
}

#[test]
fn wrap_skips_unused_slot() {
    let slots = [PriceKey::NativePx, PriceKey::NativePx, PriceKey::UsdtUsdcPx].map(|key| {
        (
            key,
            PriceErrorDuration {
                err_duration: 0.,
                first_err_time: None,
                last_err_time: None,
            },
        )
    });
    let mut out = vec![];
    assert_eq!(Pxdg.append_ring(&mut out, &slots, 2, 2, false), Ok(true));
    assert_eq!(out,b"\x92\x92\x81\xa1s\xaausdtUsdcPx\x93\xcb\0\0\0\0\0\0\0\0\xc0\xc0\x92\x81\xa1s\xa8nativePx\x93\xcb\0\0\0\0\0\0\0\0\xc0\xc0");
}
