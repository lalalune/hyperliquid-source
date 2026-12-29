use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 61] = [
    (b"locus", Field::Locus, 0),
    (b"perp_dexs", Field::PerpDexs, 1),
    (b"spot_books", Field::SpotBooks, 2),
    (b"agent_tracker", Field::AgentTracker, 3),
    (b"funding_distribute_guard", Field::FundingDistributeGuard, 4),
    (b"funding_update_guard", Field::FundingUpdateGuard, 5),
    (b"sub_account_tracker", Field::SubAccountTracker, 6),
    (b"allowed_liquidators", Field::AllowedLiquidators, 7),
    (b"bridge2", Field::Bridge2, 8),
    (b"staking", Field::Staking, 9),
    (b"c_staking", Field::CStaking, 10),
    (b"funding_err_dur_guard", Field::FundingErrDurGuard, 11),
    (b"max_order_distance_from_anchor", Field::MaxOrderDistanceFromAnchor, 12),
    (b"scheduled_freeze_height", Field::ScheduledFreezeHeight, 13),
    (b"cancel_aggressive_orders_at_open_interest_cap_guard", Field::CancelAggressiveOrdersAtOpenInterestCapGuard, 14),
    (b"last_hlp_cancel_time", Field::LastHlpCancelTime, 15),
    (b"post_only_until_time", Field::PostOnlyUntilTime, 16),
    (b"post_only_until_height", Field::PostOnlyUntilHeight, 17),
    (b"spot_twap_tracker", Field::SpotTwapTracker, 18),
    (b"user_to_display_name", Field::UserToDisplayName, 19),
    (b"book_empty_user_states_pruning_guard", Field::BookEmptyUserStatesPruningGuard, 20),
    (b"user_to_scheduled_cancel", Field::UserToScheduledCancel, 21),
    (b"hyperliquidity", Field::Hyperliquidity, 22),
    (b"spot_disabled", Field::SpotDisabled, 23),
    (b"prune_agent_idx", Field::PruneAgentIdx, 24),
    (b"max_hlp_withdraw_fraction_per_day", Field::MaxHlpWithdrawFractionPerDay, 25),
    (b"hlp_start_of_day_account_value", Field::HlpStartOfDayAccountValue, 26),
    (b"pvs", Field::Pvs, 27),
    (b"register_token_gas_auction", Field::RegisterTokenGasAuction, 28),
    (b"perp_deploy_gas_auction", Field::PerpDeployGasAuction, 29),
    (b"spot_pair_deploy_gas_auction", Field::SpotPairDeployGasAuction, 30),
    (b"hyper_evm", Field::HyperEvm, 31),
    (b"vtg", Field::Vtg, 32),
    (b"begin_block_logic_guard", Field::BeginBlockLogicGuard, 33),
    (b"user_to_evm_state", Field::UserToEvmState, 34),
    (b"multi_sig_tracker", Field::MultiSigTracker, 35),
    (b"reserve_accumulators", Field::ReserveAccumulators, 36),
    (b"partial_liquidation_cooldown", Field::PartialLiquidationCooldown, 37),
    (b"evm_enabled", Field::EvmEnabled, 38),
    (b"validator_l1_vote_tracker", Field::ValidatorL1VoteTracker, 39),
    (b"staking_link_tracker", Field::StakingLinkTracker, 40),
    (b"action_delayer", Field::ActionDelayer, 41),
    (b"default_hip3_limits", Field::DefaultHip3Limits, 42),
    (b"default_perp_dex_limits", Field::DefaultHip3Limits, 42),
    (b"hip3_stale_mark_px_guard", Field::Hip3StaleMarkPxGuard, 43),
    (b"disabled_precompiles", Field::DisabledPrecompiles, 44),
    (b"lvt", Field::Lvt, 45),
    (b"hip3_isolated_only", Field::Hip3IsolatedOnly, 46),
    (b"hip3_no_cross", Field::Hip3IsolatedOnly, 46),
    (b"initial_usdc_evm_system_balance", Field::InitialUsdcEvmSystemBalance, 47),
    (b"validator_l1_stream_tracker", Field::ValidatorL1StreamTracker, 48),
    (b"user_to_evm_to_l1_wei_remaining", Field::UserToEvmToL1WeiRemaining, 49),
    (b"dex_abstraction_enabled", Field::DexAbstractionEnabled, 50),
    (b"hil", Field::Hil, 51),
    (b"oh", Field::Oh, 52),
    (b"pt", Field::Pt, 53),
    (b"pmi", Field::Pmi, 54),
    (b"pmn", Field::Pmn, 55),
    (b"lhvt", Field::Lhvt, 56),
    (b"advt", Field::Advt, 57),
    (b"msc", Field::Msc, 58),
];

fn check(input: &[u8], expected: Field, code: u8) {
    let result = target_fn(input);
    let FieldResult::Parsed(field) = &result else {
        panic!("unexpected opaque result for {input:?}");
    };
    assert_eq!(*field, expected, "input {input:?}");
    assert_eq!(*field as u8, code);
    assert_eq!(from_ref(field).addr() - from_ref(&result).addr(), 1);
    let tag = unsafe { *(from_ref(&result) as *const u8) };
    assert_eq!(tag, 9);
}

fn ignored(input: &[u8]) {
    check(input, Field::Ignore, 59);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 52];
    for len in 0..=52 {
        ignored(&bytes[..len]);
    }
}

#[test]
fn every_single_byte_substitution() {
    for &(name, _, _) in &CASES {
        let mut changed = name.to_vec();
        for (i, &original) in name.iter().enumerate() {
            for byte in 0..=u8::MAX {
                if byte != original {
                    changed[i] = byte;
                    if !CASES.iter().any(|&(cand, _, _)| cand == changed.as_slice()) {
                        ignored(&changed);
                    }
                }
            }
            changed[i] = original;
        }
    }
}

#[test]
fn proper_prefixes_and_suffixes() {
    for &(name, _, _) in &CASES {
        for cut in 1..=name.len() {
            let suf = &name[cut..];
            if !CASES.iter().any(|&(cand, _, _)| cand == suf) {
                ignored(suf);
            }
            let pre = &name[..name.len() - cut];
            if !CASES.iter().any(|&(cand, _, _)| cand == pre) {
                ignored(pre);
            }
        }
    }
}

#[test]
fn only_the_delimited_subslice_matches() {
    for &(name, expected, code) in &CASES {
        let mut bytes = vec![0xff];
        bytes.extend_from_slice(name);
        bytes.push(0);
        ignored(&bytes);
        ignored(&bytes[1..]);
        ignored(&bytes[..bytes.len() - 1]);
        check(&bytes[1..bytes.len() - 1], expected, code);
    }
}

#[test]
fn no_case_folding_whitespace_or_unknown_aliases() {
    for &(name, _, _) in &CASES {
        let upper = name.to_ascii_uppercase();
        if !CASES.iter().any(|&(cand, _, _)| cand == upper.as_slice()) {
            ignored(&upper);
        }
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
    }
    ignored(b"perpDexs");
    ignored(b"spot-books");
    ignored(b"agentTrackers");
    ignored(b"BRIDGE2");
}

#[test]
fn long_lengths_with_valid_low_bytes() {
    for &(name, _, _) in &CASES {
        for extra in [256usize, 65536] {
            let mut padded = name.to_vec();
            padded.resize(name.len() + extra, 0);
            ignored(&padded);
        }
    }
}
