//! Synthetic #115 records at the action serializers and signature recovery calls.
use action_wire::{
    eip712::ChainSelector,
    user::{nested::*, ContainerMode, DataMode, MultiSigPayload, NamedAction, SignedAction},
    ActionContext,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-spot-deploy/actions.tsv");
const CONTEXT: ActionContext = ActionContext {
    chain: ChainSelector::Mainnet,
    nonce: 0x0123456789abcdef,
    vault_address: None,
    expires_after: None,
};
const COUNTS: [usize; 12] = [0, 1, 2, 3, 0, 2, 1, 1, 15, 16, 2, 1];
const VALUES: [u64; 12] = [
    0,
    1,
    127,
    128,
    255,
    256,
    65535,
    65536,
    4294967295,
    4294967296,
    1 << 63,
    u64::MAX,
];

fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn block<const N: usize>(start: usize) -> [u8; N] {
    std::array::from_fn(|i| (i + start) as u8)
}

fn check(spot: &SpotDeploy<'_>, selector: usize, case: usize) {
    use SpotDeploy::*;
    let count = COUNTS[case];
    let value = VALUES[case];
    let flag = case % 2 == 1;
    let text = if case == 0 {
        String::new()
    } else {
        format!("vπ{case}")
    };
    let name = format!("name{case}");
    let spec = TokenSpec {
        name: &name,
        sz_decimals: value as u8,
        wei_decimals: 255 - case as u8,
    };
    match (selector, spot) {
        (0, RegisterToken(s)) => assert_eq!(*s, spec),
        (
            1,
            RegisterToken2 {
                spec: s,
                max_gas,
                full_name,
            },
        ) => {
            assert_eq!((*s, *max_gas), (spec, value));
            let full = if case == 0 {
                String::new()
            } else {
                format!("fullπ{case}")
            };
            assert_eq!(*full_name, (!flag).then_some(full.as_str()));
        }
        (
            2,
            UserGenesis {
                token,
                user_and_wei,
                existing_token_and_wei,
                blacklist_users,
            },
        ) => {
            assert_eq!(*token, value);
            assert_eq!(
                (user_and_wei.len(), existing_token_and_wei.len()),
                (count, count)
            );
            assert_eq!(
                blacklist_users.as_ref().map(Vec::len),
                (case % 3 != 1).then_some(count)
            );
            for i in 0..count {
                assert_eq!(
                    user_and_wei[i],
                    ([i as u8 + 1; 20], format!("u{i}").as_str())
                );
                assert_eq!(
                    existing_token_and_wei[i],
                    (VALUES[i % 12], format!("t{i}").as_str())
                );
                if let Some(users) = blacklist_users {
                    assert_eq!(users[i], ([100 + i as u8; 20], i % 2 == 1))
                }
            }
        }
        (
            3,
            Genesis {
                token,
                max_supply,
                no_hyperliquidity,
            },
        ) => assert_eq!(
            (*token, *max_supply, *no_hyperliquidity),
            (value, text.as_str(), flag)
        ),
        (4, RegisterSpot { tokens }) => assert_eq!(*tokens, (value, VALUES[11 - case])),
        (
            5,
            RegisterHyperliquidity {
                spot,
                start_px,
                order_sz,
                n_orders,
                n_seeded_levels,
            },
        ) => {
            assert_eq!(
                (*spot, *n_orders, *n_seeded_levels),
                (
                    value,
                    VALUES[11 - case],
                    flag.then_some(VALUES[(case + 3) % 12])
                )
            );
            assert_eq!(*start_px, format!("px{case}"));
            assert_eq!(*order_sz, format!("sz{case}"));
        }
        (
            6,
            RequestEvmContract {
                token,
                address,
                evm_extra_wei_decimals,
            },
        ) => {
            assert_eq!((*token, *address), (value, block(case)));
            assert_eq!(
                *evm_extra_wei_decimals,
                [-128, -127, -33, -32, -1, 0, 1, 2, 15, 32, 126, 127][case]
            );
        }
        (7, SetFullName { token, full_name })
        | (
            9,
            SetDeployerTradingFeeShare {
                token,
                share: full_name,
            },
        ) => assert_eq!((*token, *full_name), (value, text.as_str())),
        (
            8,
            SetTokenAnnotation {
                token,
                annotation: a,
            },
        ) => {
            assert_eq!(*token, value);
            assert_eq!(a.category, format!("category{case}"));
            assert_eq!(a.description, format!("description{case}"));
            assert_eq!(
                a.display_name,
                (!flag).then_some(format!("display{case}").as_str())
            );
            assert_eq!(a.keywords.len(), count);
            for (i, key) in a.keywords.iter().enumerate() {
                assert_eq!(*key, format!("key{i}"));
            }
        }
        (10, SetDeployerLabel { label }) => assert_eq!(*label, text),
        (
            12,
            FreezeUser {
                token,
                user,
                freeze,
            },
        ) => assert_eq!((*token, *user, *freeze), (value, block(case), flag)),
        (11, EnableFreezePrivilege { token })
        | (13, RevokeFreezePrivilege { token })
        | (14, EnableQuoteToken { token })
        | (15, DisableQuoteToken { token }) => assert_eq!(*token, value),
        _ => panic!("wrong selector {selector} {spot:?}"),
    }
}

#[test]
fn spot_deploy_records_match_both_signing_paths() {
    let cases = CASES;
    let selectors: Vec<_> =
        include_str!("../../../research/work-items/RE-005-node115-spot-deploy/selectors.tsv")
            .lines()
            .skip(1)
            .map(|s| s.split('\t').nth(2).unwrap())
            .collect();
    let payload = MultiSigPayload {
        payload_multi_sig_user: block(21),
        outer_signer: block(41),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut variants = std::collections::BTreeSet::new();
    for line in cases.lines().skip(1) {
        let r: Vec<_> = line.split('\t').collect();
        let selector: usize = r[0].parse().unwrap();
        let case: usize = r[1].parse().unwrap();
        assert!(seen.insert((selector, case)));
        variants.insert(selector);
        let compact = bytes(r[2]);
        let named = bytes(r[3]);
        let action = NestedAction::decode(&compact)
            .unwrap_or_else(|| panic!("compact {selector} case {case}"));
        assert_eq!(action.variant().index, 27);
        assert_eq!(NestedAction::decode(&named).as_ref(), Some(&action));
        let NestedAction::SpotDeploy(spot) = &action else {
            panic!()
        };
        check(spot, selector, case);
        let key = selectors[selector];
        assert_eq!(&named[18..18 + key.len()], key.as_bytes());
        let map = NamedAction::parse(&named).unwrap();
        assert_eq!(NamedAction::parse(&compact).is_some(), compact == named);
        for (i, extra) in [None, Some(payload)].into_iter().enumerate() {
            let expected = bytes(r[4 + i]);
            assert_eq!(
                map.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
            assert_eq!(
                action.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
        }
        for (mode, wire) in [
            (ContainerMode::Array, &compact),
            (ContainerMode::Map, &named),
        ] {
            assert_eq!(&action.encode(mode).unwrap(), wire);
            let signed = SignedAction {
                action: wire,
                signature: [0; 65],
                vault_address: None,
                nonce: CONTEXT.nonce,
                expires_after: None,
                is_frontend: false,
            };
            assert_eq!(
                signed.signing_body(DataMode::Binary, &mut []).unwrap(),
                named
            );
            for cut in 0..wire.len() {
                assert!(NestedAction::decode(&wire[..cut]).is_none());
            }
            let mut corrupt = wire.clone();
            corrupt[0] -= 1;
            assert!(NestedAction::decode(&corrupt).is_none());
            corrupt[0] += 1;
            corrupt.push(0xc0);
            assert!(NestedAction::decode(&corrupt).is_none());
        }
    }
    assert_eq!(seen.len(), 192);
    assert_eq!(variants.len(), 16);
}

#[test]
fn rejects_out_of_range_decimals_and_noncanonical_fields() {
    let record = |s: &str| {
        bytes(
            CASES
                .lines()
                .find(|l| l.starts_with(s))
                .unwrap()
                .split('\t')
                .nth(2)
                .unwrap(),
        )
    };
    let base = record("6\t0\t");
    assert!(base.ends_with(&[0xd0, 0x80]));
    for bad in ["cc80", "d1ff7f", "d1ff80"] {
        let mut b = base[..base.len() - 2].to_vec();
        b.extend(bytes(bad));
        assert!(NestedAction::decode(&b).is_none());
    }
    let mut b = record("3\t1\t");
    assert_eq!(b.pop(), Some(0xc3));
    b.push(0xc2);
    assert!(NestedAction::decode(&b).is_none());
    let mut b = record("0\t0\t");
    b.truncate(b.len() - 2);
    b.extend(bytes("cd0100"));
    assert!(NestedAction::decode(&b).is_none());
}
