        use Hip3DeployActionVariant::*;
        let mut grants = std::collections::VecDeque::with_capacity(8);
        let other = BTreeSet::from([User(caller)]);
        grants.push_front((SetFeeRecipient, other.clone()));
        if case[111] != 0 {
            let mut members = BTreeSet::new();
            if case[111] >= 2 {
                for n in (1..=25).step_by(2) {
                    let mut id = [n; 20];
                    id[19] ^= u8::from(case[111] == 2);
                    members.insert(User(id));
                }
            }
            grants.push_back((HaltTrading, members));
        }
        grants.push_back((SetMarginTableIds, other.clone()));
        grants.push_back((Star(permissions::StarAction::ModifyApproval), other));
        let schema = HaltSchema {
            deployer: owner,
            grants: if case[110] == 0 {
                L1Map::Small(grants)
            } else {
                L1Map::Large(grants.into_iter().collect())
            },
        };
