use exchange::assets::{MetaError, SpotPairMeta, Token};
use exchange::stake_requirement::{
    count_requirement_units, spot_quote_stake_entries, Chain, SpotStakeToken, StakeRequirement,
    UserStakeSnapshot, STAKE_COOLDOWN_SECONDS,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

const USER: [u8; 20] = [1; 20];
const TOKEN: SpotStakeToken = SpotStakeToken {
    name: "ABC",
    deployer: Some(USER),
    disabled: None,
    disabled_at_secs: None,
};

fn pair(quote: u64) -> SpotPairMeta {
    SpotPairMeta {
        base: Token(23),
        quote: Token(quote),
    }
}

#[test]
fn quote_bounds_are_checked_after_chain_exclusions() {
    let validators = SnapshotStore::new(0);
    let empty: &[SpotStakeToken] = &[];
    for chain in [Chain::Local, Chain::Sandbox, Chain::Mainnet, Chain::Testnet] {
        assert!(
            spot_quote_stake_entries(chain, USER, &[pair(0)], empty, &validators)
                .unwrap()
                .is_empty()
        );
        for id in [1, 1390, 1391, u64::MAX] {
            let result = spot_quote_stake_entries(chain, USER, &[pair(id)], empty, &validators);
            if chain == Chain::Testnet && id <= 1390 {
                assert!(result.unwrap().is_empty());
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    MetaError::SpotTokenOutOfBounds { token: id, len: 0 }
                );
            }
        }
    }
}

#[test]
fn exact_name_and_deduplication_apply_to_quotes_only() {
    let tokens = ["ABC", "USDT0", "USDT", "USDT00", "USDT1", "usdt0"]
        .map(|name| SpotStakeToken { name, ..TOKEN });
    let mut pairs = [4, 0, 1, 5, 3, 2, 5].map(pair);
    pairs[3].base = Token(4);
    let entries = spot_quote_stake_entries(
        Chain::Mainnet,
        USER,
        &pairs,
        &tokens,
        &SnapshotStore::default(),
    )
    .unwrap();
    assert_eq!(
        entries.into_keys().collect::<Vec<_>>(),
        [2, 3, 4, 5].map(Token)
    );
}

#[test]
fn signer_and_zero_address_use_absent_deployer() {
    let mut other = USER;
    other[19] ^= 1;
    let tokens = [
        TOKEN,
        TOKEN,
        SpotStakeToken {
            deployer: None,
            ..TOKEN
        },
        SpotStakeToken {
            deployer: Some([0; 20]),
            ..TOKEN
        },
        SpotStakeToken {
            deployer: Some(other),
            ..TOKEN
        },
    ];
    let pairs = [4, 3, 2, 1].map(pair);
    let mut validators = SnapshotStore::new(13);
    validators.insert_snapshot(EpochSnapshot {
        epoch: 13,
        entries: vec![ValidatorEntry {
            key: [7; 32],
            signer: USER,
            hot_address: other,
            stake: 0,
        }],
    });
    for (epoch, user, id) in [
        (13, USER, 2),
        (13, other, 4),
        (13 + (1 << 33), USER, 1),
        (0, [0; 20], 2),
    ] {
        validators.active_epoch = epoch;
        let entries =
            spot_quote_stake_entries(Chain::Sandbox, user, &pairs, &tokens, &validators).unwrap();
        assert_eq!(entries.into_keys().collect::<Vec<_>>(), [Token(id)]);
    }
}

#[test]
fn only_explicit_false_bypasses_a_recorded_time() {
    let tokens = [None, None, Some(true), Some(false)].map(|disabled| SpotStakeToken {
        disabled,
        disabled_at_secs: Some(10),
        ..TOKEN
    });
    let mut snapshot = UserStakeSnapshot {
        user: USER,
        now_secs: STAKE_COOLDOWN_SECONDS + 10,
        in_special_user_set: true,
        ..Default::default()
    }
    .with_spot_market(
        Chain::Local,
        &[3, 1, 2, 1].map(pair),
        &tokens,
        &SnapshotStore::default(),
    )
    .unwrap();
    assert_eq!(
        count_requirement_units(StakeRequirement::SpotQuoteToken, &snapshot, false),
        3
    );
    snapshot.now_secs += 1;
    assert_eq!(
        count_requirement_units(StakeRequirement::SpotQuoteToken, &snapshot, true),
        1
    );
    assert!(snapshot.in_special_user_set);
}
