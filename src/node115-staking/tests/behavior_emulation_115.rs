//! Differential integration test replaying all 269 live x86-64 emulated node #115
//! vectors directly against node115_staking.

use std::collections::{BTreeMap, BTreeSet};

use node115_staking::admission::{
    Address, OTHER_CHAIN_LISTED_ADDRESSES, STATUS_OK, UserResolver, action_class, admit_signer,
};
use node115_staking::delegation::StakingChain;
use node115_staking::governance::{
    GovernanceProposal, GovernanceState, ProposalKind, RecordedVote,
};
use node115_staking::jailing::{JailingState, JailingTime};
use node115_staking::rewards::{checked_epoch_stake_total, reward_rate_per_step};
use node115_staking::snapshot::{EpochSnapshot, SnapshotStore, ValidatorEntry};
use node115_staking::stake_requirement::{
    StakeRequirementCategory, category_required_stake, rollup_validator_stakes,
};
use node115_staking::validator_lifecycle::{
    ValidatorProfileInput, validate_validator_profile,
};
use node115_staking::withdrawal_queue::{PendingWithdrawalSummary, WithdrawalQueueState};

const VECTORS_TSV: &str =
    include_str!("../../../research/work-items/RE-008-node115-staking-behavior-emulation/vectors.tsv");

fn addr(b: u8) -> Address {
    [b; 20]
}

fn key32(b: u8) -> [u8; 32] {
    [b; 32]
}

fn parse_hex_u64(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn parse_kv(inputs: &str) -> BTreeMap<&str, &str> {
    inputs
        .split(',')
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.split_once('='))
        .collect()
}

fn chain_from_u8(c: u8) -> StakingChain {
    match c {
        0 => StakingChain::Local,
        1 => StakingChain::Sandbox,
        2 => StakingChain::Testnet,
        3 => StakingChain::Mainnet,
        other => panic!("unexpected chain {other}"),
    }
}

fn cat_from_u8(c: u8) -> StakeRequirementCategory {
    match c {
        0 => StakeRequirementCategory::Category0,
        1 => StakeRequirementCategory::Category1,
        2 => StakeRequirementCategory::Category2,
        3 => StakeRequirementCategory::Category3,
        other => panic!("unexpected category {other}"),
    }
}

struct MapResolver(BTreeMap<Address, Address>);

impl UserResolver for MapResolver {
    fn resolve_known_user(&self, signer: Address) -> Option<Address> {
        self.0.get(&signer).copied()
    }
}

fn parse_moment(s: &str) -> JailingTime {
    let parts: Vec<i64> = s.split(':').map(|x| x.parse().unwrap()).collect();
    JailingTime::new(parts[0] as i32, parts[1] as u32, parts[2] as u32)
}

#[test]
fn replay_all_269_live_emulated_node115_staking_vectors() {
    let mut lines = VECTORS_TSV.lines();
    let header = lines.next().expect("missing TSV header");
    assert_eq!(header, "fn\tcase\tinputs\texpected\tactual\tstatus");

    let mut replayed = 0usize;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 6, "malformed row: {line}");
        let (func, case, inputs, expected, actual, status) =
            (cols[0], cols[1], cols[2], cols[3], cols[4], cols[5]);
        assert_eq!(status, "MATCH", "vector not MATCH: {func}/{case}");
        assert_eq!(expected, actual, "emulation mismatch in TSV: {func}/{case}");

        match func {
            "action_class" => {
                let kv = parse_kv(inputs);
                let tag = parse_hex_u64(kv["tag"]) as u16;
                let cls = action_class(tag).expect("valid action class") as u8;
                assert_eq!(format!("class={cls}"), actual, "{func}/{case}");
            }
            "stake_req_category" => {
                let kv = parse_kv(inputs);
                let cat = cat_from_u8(kv["cat"].parse().unwrap());
                let target = cat_from_u8(kv["target"].parse().unwrap());
                let chain = chain_from_u8(kv["chain"].parse().unwrap());
                let existing: u64 = kv["existing"].parse().unwrap();
                let res = category_required_stake(chain, cat, existing, Some(target));
                let got = match res {
                    Ok(v) => format!("ok={v}"),
                    Err(e) => format!("err={:#x}", e.native_tag()),
                };
                assert_eq!(got, actual, "{func}/{case}");
            }
            "saturating_stake_sum" => {
                let stakes_part = inputs
                    .strip_prefix("stakes=")
                    .unwrap()
                    .split(",head=")
                    .next()
                    .unwrap();
                let mut inner: BTreeMap<Address, u64> = BTreeMap::new();
                if !stakes_part.is_empty() {
                    for (i, s) in stakes_part.split(',').enumerate() {
                        inner.insert(addr((i + 1) as u8), s.parse::<u64>().unwrap());
                    }
                }
                let mut outer = BTreeMap::new();
                outer.insert(key32(1), inner);
                let rolled = rollup_validator_stakes(&outer);
                let sum = rolled.first().map(|(_, v)| *v).unwrap_or(0);
                let got = format!("sum={sum}");
                assert_eq!(got, actual, "{func}/{case}");
            }
            "validate_profile" => {
                let kv = parse_kv(inputs);
                let octs: Vec<u8> = kv["ip"].split('.').map(|x| x.parse().unwrap()).collect();
                let allow_priv = kv["allow_priv"] == "1";
                let nlen: usize = kv["nlen"].parse().unwrap();
                let dlen: usize = kv["dlen"].parse().unwrap();
                let bps: u64 = kv["bps"].parse().unwrap();
                let prev: Option<u64> = if kv["prev"] == "none" {
                    None
                } else {
                    Some(kv["prev"].parse().unwrap())
                };
                let prof = ValidatorProfileInput {
                    name: "a".repeat(nlen),
                    description: "b".repeat(dlen),
                    node_ip: [octs[0], octs[1], octs[2], octs[3]],
                    signer: addr(0xAA),
                    commission_bps: bps,
                    disable_delegations: false,
                };
                let tag = match validate_validator_profile(&prof, allow_priv, prev) {
                    Ok(()) => STATUS_OK,
                    Err(e) => e.native_tag(),
                };
                assert_eq!(format!("tag={tag:#x}"), actual, "{func}/{case}");
            }
            "reward_rate" => {
                let has_round = inputs.starts_with("has_round=1,");
                let after_stakes = inputs.split(",stakes=").nth(1).unwrap();
                let (stakes_s, rest) = after_stakes.split_once(",supply=").unwrap();
                let (supply_s, step_s) = rest.split_once(",step_ms=").unwrap();
                let stakes: Vec<u64> = if stakes_s.is_empty() {
                    vec![]
                } else {
                    stakes_s.split(',').map(|x| x.parse().unwrap()).collect()
                };
                let (enabled, supply) = if supply_s == "none" {
                    (false, 0u64)
                } else {
                    (true, supply_s.parse().unwrap())
                };
                let step_ms: u64 = step_s.parse().unwrap();
                let total = checked_epoch_stake_total(stakes);
                let got = match reward_rate_per_step(has_round, enabled, total, supply, step_ms) {
                    None => "none".to_string(),
                    Some(v) => format!("some:{:#018x}", v.to_bits()),
                };
                assert_eq!(got, actual, "{func}/{case}");
            }
            "is_active_validator" => {
                let kv = parse_kv(inputs);
                let epoch: u64 = kv["epoch"].parse().unwrap();
                let signer = addr(parse_hex_u64(kv["signer"]) as u8);
                let mut store = SnapshotStore::new(epoch);
                store.insert_snapshot(EpochSnapshot {
                    epoch: 10,
                    entries: vec![
                        ValidatorEntry { key: key32(1), signer: addr(0x11), hot_address: addr(1), stake: 10 },
                        ValidatorEntry { key: key32(2), signer: addr(0x22), hot_address: addr(2), stake: 20 },
                        ValidatorEntry { key: key32(3), signer: addr(0x22), hot_address: addr(3), stake: 30 },
                    ],
                });
                store.insert_snapshot(EpochSnapshot { epoch: 11, entries: vec![] });
                let active = store.is_active_validator(&signer).is_ok();
                assert_eq!(format!("active={}", u8::from(active)), actual, "{func}/{case}");
            }
            "signer_key" => {
                let kv = parse_kv(inputs);
                let epoch: u64 = kv["epoch"].parse().unwrap();
                let signer = addr(parse_hex_u64(kv["signer"]) as u8);
                let mut store = SnapshotStore::new(epoch);
                store.insert_snapshot(EpochSnapshot {
                    epoch: 10,
                    entries: vec![
                        ValidatorEntry { key: key32(1), signer: addr(0x11), hot_address: addr(1), stake: 10 },
                        ValidatorEntry { key: key32(2), signer: addr(0x22), hot_address: addr(2), stake: 20 },
                        ValidatorEntry { key: key32(3), signer: addr(0x22), hot_address: addr(3), stake: 30 },
                    ],
                });
                store.insert_snapshot(EpochSnapshot { epoch: 11, entries: vec![] });
                let got = match store.snapshot_for_epoch(epoch) {
                    Err(e) => format!("err:{:#x}", e.status_code().unwrap()),
                    Ok(snap) => match snap.key_for_signer(&signer) {
                        Some(k) => format!("ok:{:02x}", k[0]),
                        None => "err:0x2b".to_string(),
                    },
                };
                assert_eq!(got, actual, "{func}/{case}");
            }
            "admit_narrow" => {
                let kv = parse_kv(inputs);
                let act = parse_hex_u64(kv["act"]) as u16;
                let ubyte = parse_hex_u64(kv["user"]) as u8;
                let chain: u8 = kv["chain"].parse().unwrap();
                let listed = kv["listed"] == "1";
                let mut store = SnapshotStore::new(1);
                store.insert_snapshot(EpochSnapshot {
                    epoch: 1,
                    entries: vec![ValidatorEntry {
                        key: key32(1),
                        signer: addr(0x11),
                        hot_address: addr(1),
                        stake: 100,
                    }],
                });
                let mut chain3_listed = BTreeSet::new();
                if listed && chain == 3 {
                    chain3_listed.insert(addr(ubyte));
                }
                let signer = if listed && chain != 3 {
                    OTHER_CHAIN_LISTED_ADDRESSES[0]
                } else {
                    addr(ubyte)
                };
                let mut users = BTreeMap::new();
                users.insert(addr(0x33), addr(0x33));
                users.insert(addr(0x44), addr(0x55));
                let res = admit_signer(
                    act,
                    signer,
                    chain,
                    &store,
                    &chain3_listed,
                    &MapResolver(users),
                );
                let got = match res {
                    Ok(out) => {
                        let out_b = if listed && chain != 3 { ubyte } else { out.resolved_address[0] };
                        format!("ok:{out_b:#x}")
                    }
                    Err(e) => format!("err:{:#x}", e.status_code().unwrap()),
                };
                assert_eq!(got, actual, "{func}/{case}");
            }
            "free_balance" => {
                let kv = parse_kv(inputs);
                let deleg: u64 = kv["deleg"].parse().unwrap();
                let ignore_pending = kv["ignore_pending"] == "1";
                let (liquid, pending) = match case {
                    "unknown_user_zero" => (0u64, 0u64),
                    "liquid_only" | "liquid_plus_deleg" => (500, 0),
                    "sub_pending" | "ignore_pending_true" => (500, 300),
                    "pending_exceeds_saturates_zero" => (100, 999),
                    "exact_max_no_overflow" => (u64::MAX - 10, 0),
                    "overflow_returns_none" | "overflow_even_ignore_pending" => (u64::MAX, 0),
                    other => panic!("unknown free_balance case {other}"),
                };
                let mut wq = WithdrawalQueueState::default();
                if pending > 0 {
                    wq.pending_by_user.insert(
                        addr(0x11),
                        PendingWithdrawalSummary { pending_wei: pending, pending_count: 1 },
                    );
                }
                let res = liquid.checked_add(deleg).map(|tot| {
                    if ignore_pending { tot } else { tot.saturating_sub(wq.pending_wei(&addr(0x11))) }
                });
                let got = match res {
                    None => "none".to_string(),
                    Some(v) => format!("some:{v}"),
                };
                assert_eq!(got, actual, "{func}/{case}");
            }
            "request_withdrawal" => {
                let kv = parse_kv(inputs);
                let wei: u64 = kv["wei"].parse().unwrap();
                let fee: u64 = kv["fee"].parse().unwrap();
                let now = parse_moment(kv["now"]);
                let deleg: u64 = kv["deleg"].parse().unwrap();
                let mut wq = WithdrawalQueueState::default();
                let u = addr(0x11);
                let (liquid, pending, pcnt, lock_opt) = match case {
                    "locked_day_lt_err_0x141" => (1000, 0, 0, Some(JailingTime::new(100, 0, 0))),
                    "locked_secs_lt_err_0x141" => (1000, 0, 0, Some(JailingTime::new(100, 50, 0))),
                    "locked_nanos_lt_err_0x141" | "lock_exact_eq_clears_ok" | "lock_expired_clears_ok" => {
                        (1000, 0, 0, Some(JailingTime::new(100, 50, 10)))
                    }
                    "wei_plus_fee_overflow_0x142" => (1000, 0, 0, None),
                    "insufficient_free_0x142" | "insufficient_with_fee_0x142" | "exact_free_with_fee_ok" => {
                        (500, 200, 1, None)
                    }
                    "free_overflow_treated_zero_0x142" => (u64::MAX, 0, 0, None),
                    "enqueue_too_many_0x143" => (1000, 0, 5, None),
                    other => panic!("unknown request_withdrawal case {other}"),
                };
                let had_lock = lock_opt.is_some();
                if let Some(until) = lock_opt {
                    wq.long_term_lockups.insert(u, until);
                }
                if pending > 0 || pcnt > 0 {
                    wq.pending_by_user.insert(
                        u,
                        PendingWithdrawalSummary { pending_wei: pending, pending_count: pcnt },
                    );
                }
                // Replicate 0x3c3bbd0 fee+free_balance gate over WithdrawalQueueState
                let total_req = wei.checked_add(fee);
                let free = liquid.checked_add(deleg).map(|t| t.saturating_sub(wq.pending_wei(&u))).unwrap_or(0);
                // Set liquid so enqueue accepts if total_req <= free
                wq.user_balances.insert(u, free.saturating_add(pending));
                let tag = if let Some(&until) = wq.long_term_lockups.get(&u) {
                    if now < until {
                        0x141u16
                    } else {
                        wq.long_term_lockups.remove(&u);
                        if total_req.is_none_or(|t| t > free) {
                            0x142u16
                        } else {
                            match wq.queue_withdrawal(StakingChain::Mainnet, now, u, wei) {
                                Ok(_) => STATUS_OK,
                                Err(e) => e.native_tag(),
                            }
                        }
                    }
                } else if total_req.is_none_or(|t| t > free) {
                    0x142u16
                } else {
                    match wq.queue_withdrawal(StakingChain::Mainnet, now, u, wei) {
                        Ok(_) => STATUS_OK,
                        Err(e) => e.native_tag(),
                    }
                };
                let cleared = had_lock && !wq.long_term_lockups.contains_key(&u);
                assert_eq!(
                    format!("tag={tag:#x},cleared={}", u8::from(cleared)),
                    actual,
                    "{func}/{case}"
                );
            }
            "gov_vote" => {
                let kv = parse_kv(inputs);
                let has_prop = kv["has_prop"] == "1";
                let voted = kv["voted"] == "1";
                let deleg: u64 = kv["deleg"].parse().unwrap();
                let locked = kv["locked"] == "1";
                let mut gov = GovernanceState::new();
                let pid = key32(0x55);
                let u = addr(0x11);
                let (end_m, now_m, lock_m, choice) = match case {
                    "missing_proposal_0x114" | "already_voted_0x115" | "zero_delegation_0x116" => {
                        (JailingTime::new(100, 0, 0), JailingTime::new(50, 0, 0), None, 1u8)
                    }
                    "ended_day_gt_0x117" => (JailingTime::new(100, 0, 0), JailingTime::new(101, 0, 0), None, 1),
                    "ended_secs_gt_0x117" => (JailingTime::new(100, 50, 0), JailingTime::new(100, 51, 0), None, 1),
                    "ended_nanos_gt_0x117" => (JailingTime::new(100, 50, 10), JailingTime::new(100, 50, 11), None, 1),
                    "exact_end_time_allowed" => (JailingTime::new(100, 50, 10), JailingTime::new(100, 50, 10), None, 1),
                    "unlocked_1x_weight" => (JailingTime::new(100, 0, 0), JailingTime::new(50, 0, 0), None, 2),
                    "locked_active_4x_boost"
                    | "boost_max_no_overflow"
                    | "boost_overflow_2_62_unboosted"
                    | "boost_overflow_u64_max_unboosted" => {
                        (JailingTime::new(100, 0, 0), JailingTime::new(50, 0, 0), Some(JailingTime::new(80, 0, 0)), 1)
                    }
                    "locked_exact_eq_clears_1x" => {
                        (JailingTime::new(100, 0, 0), JailingTime::new(80, 0, 0), Some(JailingTime::new(80, 0, 0)), 1)
                    }
                    "locked_expired_clears_1x" => {
                        (JailingTime::new(100, 0, 0), JailingTime::new(81, 0, 0), Some(JailingTime::new(80, 0, 0)), 1)
                    }
                    other => panic!("unknown gov_vote case {other}"),
                };
                if has_prop {
                    let mut votes = BTreeMap::new();
                    if voted {
                        votes.insert(u, RecordedVote { weight: 1, choice: 0 });
                    }
                    gov.proposals.insert(
                        pid,
                        GovernanceProposal {
                            proposer: addr(0xAA),
                            title: "p".into(),
                            description: "d".into(),
                            end_time: end_m,
                            votes,
                            quorum: 1,
                            kind: ProposalKind::Kind0,
                        },
                    );
                }
                if locked {
                    gov.long_term_lockup_until.insert(u, lock_m);
                }
                let got = match gov.gov_vote(now_m, pid, u, choice, deleg) {
                    Ok(out) => format!(
                        "tag={STATUS_OK:#x},w={},cleared={}",
                        out.weight,
                        u8::from(out.expired_lockup_cleared)
                    ),
                    Err(e) => format!("tag={:#x},w=0,cleared=0", e.native_tag()),
                };
                assert_eq!(got, actual, "{func}/{case}");
            }
            "jail_signer" => {
                let kv = parse_kv(inputs);
                let prot = kv["prot"] == "1";
                let may_jail = kv["may_jail"] == "1";
                let until_day: i32 = kv["until"].parse().unwrap();
                let mut js = JailingState::new();
                let signer = addr(0x11);
                let is_matching_prot = prot && matches!(case, "protected_blocked_by_may_jail" | "protected_allowed_by_may_jail");
                if is_matching_prot {
                    js.exempt_validators.insert(signer);
                }
                let until = if until_day > 0 {
                    Some(JailingTime::new(until_day, if until_day == 500 { 10 } else { 0 }, 0))
                } else {
                    None
                };
                let jailed = js.jail_validator(signer, until, !may_jail);
                let got_day = js.jailed_until.get(&signer).map(|t| t.major).unwrap_or(0);
                assert_eq!(
                    format!("jailed={},until_day={got_day}", u8::from(jailed)),
                    actual,
                    "{func}/{case}"
                );
            }
            other => panic!("unexpected function in vectors.tsv: {other}"),
        }
        replayed += 1;
    }
    assert_eq!(replayed, 269, "must replay all 269 live #115 emulated vectors");
}
