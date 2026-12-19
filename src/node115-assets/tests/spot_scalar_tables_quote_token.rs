use node115_assets::{
    SpotAsset, SpotMeta, SpotPairMeta, SpotTokenMeta, Token, spot_scalar_conversions,
};

#[test]
fn to_scalar_conversion_tables_uses_quote_token_matching_scaled_product() {
    // Token 0 (quote, e.g. USDC): wei_decimals - sz_decimals = 8 - 6 = 2 -> scale 10^2
    // Token 1 (base,  e.g. PURR): wei_decimals - sz_decimals = 8 - 2 = 6 -> scale 10^6
    let meta = SpotMeta::new(
        vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }],
        vec![
            SpotTokenMeta {
                sz_decimals: 6,
                wei_decimals: 8,
            },
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 8,
            },
        ],
    );

    let expected = meta.scaled_product(SpotAsset(0), 5_000_000, 2).unwrap();
    assert_eq!(expected, 100_000);

    let (pair_tokens, tokens) = meta.to_scalar_conversion_tables();
    assert_eq!(
        pair_tokens,
        vec![0],
        "pair_tokens must reference quote token (+0x08)"
    );

    let view = spot_scalar_conversions::Metadata {
        pair_tokens: &pair_tokens,
        tokens: &tokens,
    };
    assert_eq!(view.unscale_product(5_000_000, 2, 0), Ok(expected));
}
