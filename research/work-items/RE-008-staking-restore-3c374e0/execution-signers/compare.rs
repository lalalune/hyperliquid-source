use node115_staking::{
    delegation::UserDelegation,
    snapshot::membership::{ExecutionSigners, ExecutionStakeRow},
    *,
};
use std::io::Read;
fn key(hex: &str) -> Address {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}
fn main() {
    let mut data = String::new();
    std::io::stdin().read_to_string(&mut data).unwrap();
    let mut tokens = data.split_whitespace();
    macro_rules! next {
        () => {
            tokens.next().unwrap()
        };
    }
    macro_rules! count {
        () => {
            0..next!().parse::<usize>().unwrap()
        };
    }
    let (mut w, mut m) = (0, 0);
    for i in 1..=332 {
        let mut state = ValidatorLifecycleState::default();
        let mut live = DelegationState::default();
        let mut row = ExecutionStakeRow::default();
        live.min_self_delegation_for_delegations = next!().parse().unwrap();
        row.stake.limit = match next!() {
            "-" => None,
            s => Some(s.parse().unwrap()),
        };
        for _ in count!() {
            state.protected_validators.insert(key(next!()));
        }
        for _ in count!() {
            row.stake.active.insert(
                key(next!()),
                ActiveValidatorStake {
                    epoch_min_stake: next!().parse().unwrap(),
                    current_stake: 0,
                },
            );
        }
        for _ in count!() {
            state.validators.insert(
                key(next!()),
                RegisteredValidator {
                    profile: ValidatorProfileInput {
                        signer: key(next!()),
                        node_ip: [8; 4],
                        name: "v".into(),
                        description: String::new(),
                        commission_bps: 0,
                        disable_delegations: false,
                    },
                    registered_at: Default::default(),
                    last_signer_or_ip_change: Default::default(),
                    total_delegated: 0,
                },
            );
        }
        for _ in count!() {
            live.user_delegations
                .entry(key(next!()))
                .or_default()
                .insert(
                    key(next!()),
                    UserDelegation {
                        amount: next!().parse().unwrap(),
                        locked_until: Default::default(),
                    },
                );
        }
        for _ in count!() {
            row.members.insert(key(next!()));
        }
        let expected = ExecutionSigners {
            weights: (count!())
                .map(|_| (key(next!()), next!().parse().unwrap()))
                .collect(),
            members: (count!()).map(|_| key(next!())).collect(),
        };
        assert_eq!(row.project(&state, &live), expected, "case {i}");
        w += expected.weights.len();
        m += expected.members.len();
    }
    assert!(tokens.next().is_none());
    assert_eq!((w, m), (4752, 1892));
    println!("332 payloads matched, {w} weights and {m} members");
}
