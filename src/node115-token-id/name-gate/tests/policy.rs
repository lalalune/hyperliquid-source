use node115_token_id::TokenSpec;
use node115_token_name_gate::policy::{validate_spec_policy, PolicyError::*};

fn spec(name: &str, sz_decimals: u8, wei_decimals: u8) -> TokenSpec<'_> {
    TokenSpec {
        name,
        sz_decimals,
        wei_decimals,
    }
}

#[test]
fn every_decimal_pair_and_bootstrap_index() {
    for sz in 0..=255 {
        for wei in 0..=255 {
            for index in [0, 1, 2, u64::MAX] {
                let name = match index {
                    0 => "USDC",
                    1 => "PURR",
                    _ => "ordinary",
                };
                let expected = if index == 0 {
                    if sz == 8 && wei == 8 {
                        Ok(())
                    } else {
                        Err(FirstToken)
                    }
                } else if sz > 5 {
                    Err(SizeDecimals)
                } else if u16::from(wei) < u16::from(sz) + 5 {
                    Err(WeiDecimals)
                } else {
                    Ok(())
                };
                assert_eq!(
                    validate_spec_policy(&spec(name, sz, wei), index, None, |_| panic!("lookup")),
                    expected
                );
            }
        }
    }
}

#[test]
fn exact_names_prefix_boundaries_and_lazy_lookup() {
    let reserved = [
        "PURR", "USDC", "USDT", "USDH", "USD", "HL", "HLx", "HYP", "HYPER", "HYPEX", "HL\0", "HYPé",
    ];
    let ordinary = [
        "", "H", "HY", "US", "USDX", "PURRX", "usd", "hl", "hyp", "HYPE", "éHL", "H\0L",
    ];
    for name in reserved.into_iter().chain(ordinary) {
        let expected_reserved = reserved.contains(&name);
        let mut calls = 0;
        let input = spec(name, 5, 10);
        let result = validate_spec_policy(&input, 2, None, |passed| {
            calls += 1;
            assert_eq!(*passed, input);
            Some([7; 20])
        });
        assert_eq!(calls, usize::from(expected_reserved));
        assert_eq!(
            result,
            if expected_reserved {
                Err(CanonicalName)
            } else {
                Ok(())
            }
        );
    }
}

#[test]
fn every_owner_byte_is_required_and_lookup_precedes_missing_deployer() {
    let input = spec("HLtoken", 0, 5);
    let owner = core::array::from_fn(|i| i as u8);
    assert_eq!(
        validate_spec_policy(&input, 2, Some(&owner), |_| Some(owner)),
        Ok(())
    );
    for i in 0..20 {
        let mut wrong = owner;
        wrong[i] ^= 1;
        assert_eq!(
            validate_spec_policy(&input, 2, Some(&wrong), |_| Some(owner)),
            Err(CanonicalName)
        );
    }
    assert_eq!(
        validate_spec_policy(&input, 2, Some(&owner), |_| None),
        Err(CanonicalName)
    );
    let mut called = false;
    assert_eq!(
        validate_spec_policy(&input, 2, None, |_| {
            called = true;
            None
        }),
        Err(CanonicalName)
    );
    assert!(called);
}

#[test]
fn error_order_and_hype_exception() {
    let owner = [0; 20];
    for (sz, wei, expected) in [
        (6, 0, SizeDecimals),
        (5, 9, WeiDecimals),
        (5, 10, UnexpectedDeployer),
    ] {
        assert_eq!(
            validate_spec_policy(&spec("HYPE", sz, wei), 2, Some(&owner), |_| panic!(
                "lookup"
            )),
            Err(expected)
        );
    }
    for (index, expected) in [(0, FirstToken), (1, SecondToken)] {
        assert_eq!(
            validate_spec_policy(&spec("HYPE", 5, 10), index, None, |_| panic!("lookup")),
            Err(expected)
        );
        assert_eq!(
            validate_spec_policy(&spec("HYPE", 5, 10), index, Some(&owner), |_| panic!(
                "lookup"
            )),
            Err(UnexpectedDeployer)
        );
    }
    assert_eq!(
        validate_spec_policy(&spec("HYPE", 5, 10), 2, None, |_| panic!("lookup")),
        Ok(())
    );
    for name in ["purr", "PURRX", "USDC"] {
        assert_eq!(
            validate_spec_policy(&spec(name, 5, 10), 1, None, |_| panic!("lookup")),
            Err(SecondToken)
        );
    }
}
