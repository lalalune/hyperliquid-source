use node115_staking::{
    DelegationState, JailingTime, UserDelegation, ValidatorLifecycleState, ValidatorProfileInput,
    validator_lifecycle::RegisteredValidator,
};
fn main() {
    let t = JailingTime::new(719164, 1, 0);
    let mut live = ValidatorLifecycleState::default();
    let mut d = DelegationState::default();
    for profiles in 0..8 {
        for protected in 0..8 {
            live.validators.clear();
            live.protected_validators.clear();
            for i in 0..3 {
                if profiles & (1 << i) != 0 {
                    live.validators.insert(
                        [i; 20],
                        RegisteredValidator {
                            profile: ValidatorProfileInput {
                                signer: [i + 10; 20],
                                node_ip: [8, 8, 8, i],
                                name: String::new(),
                                description: String::new(),
                                commission_bps: 0,
                                disable_delegations: true,
                            },
                            registered_at: t,
                            last_signer_or_ip_change: t,
                            total_delegated: 0,
                        },
                    );
                }
                if protected & (1 << i) != 0 {
                    live.protected_validators.insert([i; 20]);
                }
            }
            for m in [0, 1, 1 << 63, u64::MAX] {
                d.min_self_delegation_for_delegations = m;
                for code in 0..125usize {
                    d.user_delegations.clear();
                    for i in 0..3u8 {
                        let v = code / 5usize.pow(i.into()) % 5;
                        if v > 0 {
                            d.user_delegations.entry([i; 20]).or_default().insert(
                                [i; 20],
                                UserDelegation {
                                    amount: [0, 0, 1, 1 << 63, u64::MAX][v],
                                    locked_until: t,
                                },
                            );
                        }
                    }
                    for limit in [Some(0), Some(1), Some(2), None] {
                        let rows = live.select_ranked_owners(
                            &d,
                            [([2; 20], 0), ([0; 20], 7), ([1; 20], 9)],
                            limit,
                        );
                        println!(
                            "{}",
                            rows.0
                                .iter()
                                .map(|(a, w)| (w + 1) << (8 * a[0]))
                                .sum::<u64>()
                        );
                    }
                }
            }
        }
    }
}
