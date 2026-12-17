use node115_assets::{
    MetaError, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, SpotAsset, SpotMeta, SpotPairMeta,
    SpotTokenMeta, Token,
};

fn perp(sz_decimals: u8) -> PerpMeta {
    PerpMeta::new(
        Pdi(1),
        vec![PerpAssetMeta {
            name: String::new(),
            sz_decimals,
            max_leverage: 1,
        }],
    )
}

fn spot(sz_decimals: u8, wei_decimals: u8) -> SpotMeta {
    SpotMeta::new(
        vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }],
        vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals,
            },
            SpotTokenMeta {
                sz_decimals,
                wei_decimals: 0,
            },
        ],
    )
}

#[test]
fn advance_always_adds_one_tick_even_on_exact_multiples() {
    let meta = perp(4);
    let id = PerpAsset(10_000);
    assert_eq!(
        meta.relative_price(id, Px(123_450), 0., true),
        Ok(Px(123_460))
    );
    assert_eq!(
        meta.relative_price(id, Px(1_234_567), 0., false),
        Ok(Px(1_234_500))
    );
    assert_eq!(
        meta.relative_price(id, Px(100_000), 0.125, true),
        Ok(Px(87_501))
    );
    assert_eq!(
        meta.relative_price(id, Px(100_000), 0.125, false),
        Ok(Px(112_500))
    );
    assert_eq!(
        meta.relative_price(id, Px(99_999), 0.5, false),
        Ok(Px(149_990))
    );
    assert_eq!(meta.relative_price(id, Px(3), 0.5, true), Ok(Px(3)));
}

#[test]
fn nonfinite_floor_and_saturated_tick_product() {
    let id = PerpAsset(10_000);
    for diff in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(perp(6).relative_price(id, Px(10), diff, false), Ok(Px(1)));
        assert_eq!(perp(6).relative_price(id, Px(10), diff, true), Ok(Px(2)));
    }
    assert_eq!(
        perp(0).relative_price(id, Px(u64::MAX), 0., true),
        Ok(Px(u64::MAX))
    );
    assert_eq!(
        perp(6).relative_price(id, Px(u64::MAX), 0., true),
        Ok(Px(u64::MAX))
    );
    assert_eq!(
        perp(6).relative_price(id, Px(1), f64::MAX, false),
        Ok(Px(u64::MAX))
    );
    assert_eq!(
        perp(6).relative_price(id, Px(2), f64::MAX, false),
        Ok(Px(1))
    );
}

#[test]
fn perp_validation_is_required_even_for_zero() {
    assert!(matches!(
        perp(7).price_divisor(PerpAsset(0), Px(0)),
        Err(MetaError::PdiMismatch { .. })
    ));
    assert!(matches!(
        perp(7).price_divisor(PerpAsset(10_001), Px(0)),
        Err(MetaError::PerpOutOfBounds { .. })
    ));
    assert_eq!(
        perp(7).price_divisor(PerpAsset(10_000), Px(0)),
        Err(MetaError::InvalidPerpSzDecimals(7))
    );
}

#[test]
fn override_uses_base_before_either_token_lookup() {
    let mut s = spot(8, 7);
    let pair = SpotAsset(0);
    assert!(matches!(
        s.price_divisor(pair, Px(0), |_| false),
        Err(MetaError::SpotDecimalUnderflow { .. })
    ));
    s.tokens.clear();
    assert!(matches!(
        s.price_divisor(SpotAsset(1), Px(0), |_| unreachable!()),
        Err(MetaError::SpotPairOutOfBounds { .. })
    ));
    assert_eq!(s.price_divisor(pair, Px(0), |t| t == Token(1)), Ok(1000));
    assert_eq!(
        s.relative_price(pair, Px(100), 0., true, |_| true),
        Ok(Px(1000))
    );
    assert_eq!(
        s.relative_price(pair, Px(100), 0., false, |_| true),
        Ok(Px(1))
    );
    assert_eq!(
        s.price_divisor(pair, Px(0), |t| t == Token(0)),
        Err(MetaError::SpotTokenOutOfBounds { token: 0, len: 0 })
    );
}

#[test]
fn exponent_overflow_keeps_significant_digit_scale() {
    for d in [19, 20, 31, 32, 255] {
        assert_eq!(
            spot(0, d).price_divisor(SpotAsset(0), Px(u64::MAX), |_| false),
            Ok(1_000_000_000_000_000)
        );
    }
}
