        use exchange::stake_requirement::{Hip3DexStakeEntry, Hip3StakeStateTag, SpotQuoteTokenStakeEntry};
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet][case[3] as usize];
        let funds = u64::from_le_bytes(case[112..120].try_into().unwrap());
        let decision = resume_with_stake(&mut ex, coin, caller, |row| {
            assert!(std::ptr::eq(row, selected));
            &schema
        }, chain, |state, who| {
            charged[0] = 4;
            charged[1..].copy_from_slice(&who);
            let profile = case[4] & 7;
            UserStakeSnapshot {
                user: who, now_secs: 0,
                account_disallowed_for_deploy: true,
                account_and_sub_account_values: vec![u64::MAX],
                perp_dexs: state.chs.iter().filter(|r| r.kind_niche != i64::MIN).map(|row| {
                    assert_eq!(row.flag_468, 0);
                    Hip3DexStakeEntry {
                        is_hip3: true, deployer: schema.deployer,
                        state_tag: Hip3StakeStateTag::Active0, disabled_at_secs: None,
                    }
                }).collect(),
                spot_quote_tokens: vec![SpotQuoteTokenStakeEntry {
                    is_disabled: false, disabled_at_secs: None,
                }; (profile & 1) as usize],
                in_special_user_set: profile & 2 != 0,
                is_active_outcome_deployer: profile & 4 != 0,
                active_stake: (case[4] < 8).then_some(funds),
            }
        }, &mut result);
