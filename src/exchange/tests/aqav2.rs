use exchange::{
    action_dispatch::accounts::AccountState,
    action_wire::user::{Aqav2Role, L1Action},
    aqav2::{Aqav2Authorization, Aqav2Outcome, ALREADY_AUTHORIZED, NONZERO_TOKEN, UNKNOWN_TOKEN},
    assets::Token,
    clock::ExchangeTime,
    orchestrator::Exchange,
    outcome::OutcomeDeployers,
    stake_requirement::{
        Chain, SpotStakeToken, StakeCheckOutcome, StakeInputs, TAG_INSUFFICIENT_STAKE, TAG_OK,
    },
};
use node115_staking::SnapshotStore;

const USER: [u8; 20] = [3; 20];
const PRICE: u64 = 50_000_000_000_000;

#[test]
fn token_and_duplicate_checks_precede_stake_admission() {
    let mut exchange = Exchange::new();
    let current = Aqav2Authorization {
        token: Token(0),
        role: Aqav2Role::Technical,
    };
    exchange.aqav2_roles.insert(USER, current);
    let inputs = StakeInputs {
        now: ExchangeTime::MAX,
        chain: Chain::Mainnet,
        accounts: &AccountState::default(),
        volumes: &Default::default(),
        subaccounts: &[],
        validators: &SnapshotStore::default(),
        outcome_deployers: &OutcomeDeployers::Small(Default::default()),
        tokens: &[SpotStakeToken {
            name: "ABC",
            deployer: None,
            disabled: None,
            disabled_at_secs: None,
        }; 2],
    };
    for (token, tag) in [
        (u64::MAX, UNKNOWN_TOKEN),
        (2, UNKNOWN_TOKEN),
        (1, NONZERO_TOKEN),
        (0, ALREADY_AUTHORIZED),
    ] {
        let outcome = exchange
            .authorize_aqav2_role(USER, Token(token), Aqav2Role::Treasury, &inputs)
            .unwrap();
        assert_eq!(outcome, Aqav2Outcome::Rejected(tag));
        assert_eq!(outcome.action_tag(), 15);
        assert_eq!(exchange.aqav2_roles.get(&USER), Some(&current));
    }
}

#[test]
fn authorization_adds_exactly_one_persistent_unit_only_after_success() {
    for role in [Aqav2Role::Technical, Aqav2Role::Treasury] {
        let mut exchange = Exchange::new();
        let mut accounts = AccountState::default();
        let action = L1Action::AuthorizeAqav2Role { token: 0, role };
        assert_eq!(action.variant().canonical_tag, 0xda);
        for balance in [PRICE - 1, PRICE] {
            accounts.staking.user_balances.insert(USER, balance);
            let inputs = StakeInputs {
                now: ExchangeTime::MAX,
                chain: Chain::Mainnet,
                accounts: &accounts,
                volumes: &Default::default(),
                subaccounts: &[],
                validators: &SnapshotStore::default(),
                outcome_deployers: &OutcomeDeployers::Small(Default::default()),
                tokens: &[SpotStakeToken {
                    name: "ABC",
                    deployer: None,
                    disabled: None,
                    disabled_at_secs: None,
                }],
            };
            let (arm, outcome) = exchange
                .dispatch_tag(action.variant().canonical_tag, |state, _| {
                    state
                        .authorize_aqav2_role(USER, Token(0), role, &inputs)
                        .unwrap()
                })
                .unwrap();
            assert_eq!(arm.handler_va, 0x2c05370);
            if balance < PRICE {
                assert_eq!(outcome, Aqav2Outcome::Rejected(TAG_INSUFFICIENT_STAKE));
                assert!(exchange.aqav2_roles.is_empty());
            } else {
                assert_eq!(outcome, Aqav2Outcome::Authorized);
                assert_eq!(outcome.action_tag(), 14);
                assert_eq!(
                    exchange.aqav2_roles.get(&USER),
                    Some(&Aqav2Authorization {
                        token: Token(0),
                        role
                    })
                );
                assert_eq!(
                    exchange.authorize_aqav2_role(USER, Token(0), role, &inputs),
                    Ok(Aqav2Outcome::Rejected(ALREADY_AUTHORIZED))
                );
            }
            assert_eq!(
                exchange.check_stake_requirement(USER, None, &inputs),
                Ok(StakeCheckOutcome::Ok {
                    tag: TAG_OK,
                    total_required: if balance == PRICE { PRICE } else { 0 },
                })
            );
        }
    }
}
