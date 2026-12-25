use l1_shared::decimal_scaler::{scale_decimal_to_u64, Decimal96, ScalerMode};
use node115_oracle_named_admission::{project_tagged_action, Counts, Scalar};

fn counts(first: Option<u64>, second: Option<u64>) -> Counts {
    Counts {
        oracle_pxs: 10_000,
        external_perp_pxs: 10_000,
        usdt_usdc_px: first,
        native_px: second,
    }
}

fn scale(d: Decimal96, mode: u8, digits: u8) -> Result<u64, u16> {
    scale_decimal_to_u64(d, ScalerMode::from_byte(mode), digits).map(|out| out.value)
}

#[test]
fn tagged_lanes_scale_before_collection_limits() {
    let mut action = [0u8; 0x78];
    for (at, word) in [
        (0, 0x9eu64),
        (0x20, 10000),
        (0x40, 10000),
        (0x48, 100),
        (0x58, 100),
        (0x60, 1),
        (0x70, 1),
    ] {
        action[at..at + 8].copy_from_slice(&word.to_le_bytes());
    }
    let mut calls = Vec::new();
    let got = project_tagged_action(&action)
        .unwrap()
        .admit(
            |lane, len| {
                calls.push((lane as u16, len));
                let m = if lane == Scalar::UsdtUsdcPx { 25 } else { 35 };
                Ok(Decimal96::new(false, 7, m).unwrap())
            },
            scale,
        )
        .unwrap();
    assert_eq!(calls, [(0, 100), (0x100, 1)]);
    assert_eq!(got.usdt_usdc_px.unwrap().get(), 2);
    assert_eq!(got.native_px.unwrap().get(), 4);
}

#[test]
fn both_lanes_fold_scaler_failure_and_zero() {
    for c in [counts(Some(1), None), counts(None, Some(1))] {
        for d in [
            Decimal96::ZERO,
            Decimal96::new(false, 7, 5).unwrap(),
            Decimal96::new(true, 0, 1).unwrap(),
            Decimal96::new(false, 6, 0x7fff_ffff_ffff_ffff).unwrap(),
        ] {
            assert_eq!(c.admit(|_, _| Ok(d), scale), Err(0xad));
        }
        let max = Decimal96::new(false, 6, 0x7fff_ffff_ffff_fffe).unwrap();
        let out = c.admit(|_, _| Ok(max), scale).unwrap();
        assert_eq!(
            out.native_px.or(out.usdt_usdc_px).unwrap().get(),
            0x7fff_ffff_ffff_fffe
        );
    }
}

#[test]
fn first_failure_and_presence() {
    let mut c = counts(Some(0), Some(101));
    c.oracle_pxs = 10_001;
    assert_eq!(
        c.admit(
            |lane, len| {
                assert_eq!((lane, len), (Scalar::UsdtUsdcPx, 0));
                Err(0xb0)
            },
            scale
        ),
        Err(0xb0)
    );
    c.native_px = Some(100);
    assert_eq!(
        c.admit(
            |lane, _| match lane {
                Scalar::UsdtUsdcPx => Ok(Decimal96::new(false, 0, 1).unwrap()),
                Scalar::NativePx => Err(0xb0),
            },
            scale
        ),
        Err(0xb0)
    );
    for n in [101, u64::MAX] {
        for c in [counts(Some(n), None), counts(None, Some(n))] {
            assert_eq!(c.admit(|_, _| panic!(), scale), Err(0x158));
        }
    }
    for n in [10_001, u64::MAX] {
        for c in [
            Counts {
                oracle_pxs: n,
                ..counts(None, None)
            },
            Counts {
                external_perp_pxs: n,
                ..counts(None, None)
            },
        ] {
            assert_eq!(c.admit(|_, _| panic!(), scale), Err(0x158));
        }
    }
    assert_eq!(
        counts(None, None).admit(|_, _| panic!(), scale),
        Ok(Default::default())
    );
}
