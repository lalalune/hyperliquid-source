// SPDX-License-Identifier: MIT
// Appended to the parent packet's bridge and owners projection for a source-only run.
use node115_staking::{
    ValidatorLifecycleState, ValidatorProfileInput, snapshot::SelectedOwners,
    validator_lifecycle::RegisteredValidator,
};

fn key(id: usize) -> [u8; 20] {
    let mut addr = [0x80; 20];
    addr[12..].copy_from_slice(&(id as u64).to_be_bytes());
    addr
}

fn main() {
    for n in [10, 11, 32, 63, 64, 65, 127, 128, 129, 257, 513, 1025] {
        for reverse in [false, true] {
            let mut state = ValidatorLifecycleState::default();
            let mut profiles = BTreeMap::new();
            let mut selected = SelectedOwners::default();
            let mut last = BTreeMap::new();
            let mut first = BTreeMap::new();
            // Two disjoint owner sets. Each projected signer also occurs once
            // as an unregistered fallback. Reverse which side arrives last.
            for id in 0..2 * n {
                let owner = key(id);
                let weight = if id == 0 { u64::MAX } else { id as u64 };
                selected.0.insert(owner, weight);
                let signer = if (id < n) != reverse {
                    let signer = key((if reverse { 0 } else { n }) + (id * 17 + 3) % n);
                    profiles.insert(
                        Address(owner),
                        Profile {
                            prefix: [0; 7],
                            tag: 0,
                            signer: Address(signer),
                            tail: 0,
                        },
                    );
                    state.validators.insert(
                        owner,
                        RegisteredValidator {
                            profile: ValidatorProfileInput {
                                signer,
                                node_ip: [8; 4],
                                name: String::new(),
                                description: String::new(),
                                commission_bps: 0,
                                disable_delegations: false,
                            },
                            registered_at: Default::default(),
                            last_signer_or_ip_change: Default::default(),
                            total_delegated: 0,
                        },
                    );
                    signer
                } else {
                    owner
                };
                first.entry(signer).or_insert(weight);
                last.insert(signer, weight);
            }
            // Overflow of the total keeps distinct weights through scaling.
            assert_eq!(
                selected.voting_weights(&state.protected_validators),
                selected.0
            );
            let input: BTreeMap<_, _> = selected.0.iter().map(|(&k, &w)| (Address(k), w)).collect();
            let ctx = Context {
                prefix: [0; 26],
                profiles: L1Map::Large(profiles),
            };
            let result = owners(Owned::Large(input.into_iter()), &ctx);
            assert_eq!(matches!(result, L1Map::Large(_)), n > 64);
            let projected: BTreeMap<_, _> = match result {
                L1Map::Large(t) => t.into_iter().collect(),
                L1Map::Small(v) => v.into_iter().collect(),
            };
            let expected: BTreeMap<_, _> = projected.into_iter().map(|(k, w)| (k.0, w)).collect();
            assert_eq!(expected.len(), n);
            assert_ne!(expected, first);
            assert_eq!(expected, last);
            assert_eq!(state.signer_weights(&selected), expected);
            println!(
                "rows={} registered_later={reverse} keys={n} first-wins rejected",
                n * 2
            );
        }
    }
}
