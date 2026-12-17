use node115_staking::{
    ActiveValidatorStake, DelegationState, JailingTime, ValidatorLifecycleState,
    ValidatorProfileInput, validator_lifecycle::RegisteredValidator,
};
use std::collections::BTreeMap;
fn main() {
    let t = JailingTime::new(719164, 1, 0);
    let mut live = ValidatorLifecycleState::default();
    let d = DelegationState::default();
    for n in [0, 1, 2, 3, 19, 20, 21, 22, 64, 65, 129] {
        for seed in 0..256u64 {
            let mut active = BTreeMap::new();
            live.validators.clear();
            live.protected_validators.clear();
            for i in 0..n {
                let mut a = [7; 20];
                a[19] = i;
                let k = seed + u64::from(i) * 17;
                if k % 7 == 0 {
                    live.protected_validators.insert(a);
                }
                if k % 11 != 0 {
                    live.validators.insert(
                        a,
                        RegisteredValidator {
                            profile: ValidatorProfileInput {
                                signer: [i; 20],
                                node_ip: [8, 8, 8, i],
                                name: String::new(),
                                description: String::new(),
                                commission_bps: 0,
                                disable_delegations: false,
                            },
                            registered_at: t,
                            last_signer_or_ip_change: t,
                            total_delegated: 0,
                        },
                    );
                }
                let v = [0, 1, 2, 1 << 63, u64::MAX][((k ^ (k >> 3)) % 5) as usize];
                active.insert(
                    a,
                    ActiveValidatorStake {
                        epoch_min_stake: v,
                        current_stake: u64::MAX,
                    },
                );
            }
            for limit in [Some(0), Some(1), Some(2), Some(7), Some(20), Some(21), None] {
                let owners = live.select_epoch_owners(&active, limit, &d);
                for (a, w) in owners.0 {
                    print!("{}={} ", a[19], w);
                }
                println!();
            }
        }
    }
}
