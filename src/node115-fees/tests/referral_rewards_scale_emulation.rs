//! RE-004 #3913: `FeeLifecycleTracker::active_referral_discount`,
//! `FeeLifecycleTracker::claim_rewards`, and `FeeDistributionRecord::scale_x100` against
//! node #115 `0x3c17390`, `0x3c17fc0`, and `0x46a6860` interpreted by
//! `research/work-items/RE-004-node115-referral-rewards-scale-emulation-115/verify.py`.

use std::collections::BTreeMap;

use node115_fees::credit::FeeDistributionRecord;
use node115_fees::lifecycle::{
    CLAIM_REWARD_MIN_USDC_WEI, FeeLifecycleTracker, UserFeeLifecycleState, UserRewardEntry,
};
use node115_fees::tiers::{BaseFeeRates, FeeSchedule};

const CASES: &str = include_str!(
    "../../../research/work-items/RE-004-node115-referral-rewards-scale-emulation-115/cases.tsv"
);

fn empty_schedule(referral_discount: f64) -> FeeSchedule {
    FeeSchedule {
        rates: BaseFeeRates {
            perp_cross: 0.0,
            perp_add: 0.0,
            spot_cross: 0.0,
            spot_add: 0.0,
        },
        vip_tiers: Vec::new(),
        mm_tiers: Vec::new(),
        referral_discount,
        referrer_keep: 0.0,
        destination: [0u8; 20],
        extra_destination_fractions: Vec::new(),
        stake_discount_tiers: Vec::new(),
        weigh_spot_volume_double: false,
    }
}

#[test]
fn referral_rewards_and_scale_match_interpreted_target_bodies() {
    let user = [0x33u8; 20];
    let referrer = [0x44u8; 20];
    let addr_a = [0xaau8; 20];
    let addr_b = [0xbbu8; 20];

    let (mut ref_count, mut claim_count, mut scale_count) = (0usize, 0usize, 0usize);

    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "ref" => {
                assert_eq!(f.len(), 9, "{line}");
                let label = f[1];
                let present = f[2] == "1";
                let has_ref: u8 = f[3].parse().unwrap();
                let discount = f64::from_bits(u64::from_str_radix(f[6], 16).unwrap());
                let expected_bits = u64::from_str_radix(f[7], 16).unwrap();

                let mut tracker = FeeLifecycleTracker::new(empty_schedule(discount), 3_600_000);
                if present {
                    let mut state = UserFeeLifecycleState::default();
                    if has_ref == 1 {
                        state.referrer = Some(referrer);
                    }
                    if f[5] != "none" {
                        for row in f[5].split(';') {
                            let (tok, vlm) = row.split_once(':').unwrap();
                            state.token_states.insert(
                                tok.parse().unwrap(),
                                UserRewardEntry {
                                    cum_raw_vlm: vlm.parse().unwrap(),
                                    unclaimed_rewards: 0,
                                    claimed_rewards: 0,
                                },
                            );
                        }
                    }
                    tracker.user_states.insert(user, state);
                }

                let got = tracker.active_referral_discount(&user);
                assert_eq!(got.to_bits(), expected_bits, "ref: {label}");
                ref_count += 1;
            }
            "claim" => {
                assert_eq!(f.len(), 9, "{line}");
                let label = f[1];
                let present = f[2] == "1";
                let expected_status = u16::from_str_radix(f[5], 16).unwrap();

                let mut tracker = FeeLifecycleTracker::new(empty_schedule(0.0), 3_600_000);
                if present {
                    let mut state = UserFeeLifecycleState::default();
                    if f[3] != "none" {
                        for row in f[3].split(';') {
                            let p: Vec<&str> = row.split(':').collect();
                            state.token_states.insert(
                                p[0].parse().unwrap(),
                                UserRewardEntry {
                                    cum_raw_vlm: 0,
                                    unclaimed_rewards: p[1].parse().unwrap(),
                                    claimed_rewards: p[2].parse().unwrap(),
                                },
                            );
                        }
                    }
                    tracker.user_states.insert(user, state);
                }

                let mut thresholds = BTreeMap::<usize, Option<u64>>::new();
                if f[4] != "none" {
                    for row in f[4].split(';') {
                        let (tok, val) = row.split_once(':').unwrap();
                        let thr = if val == "-" {
                            None
                        } else {
                            Some(val.parse().unwrap())
                        };
                        thresholds.insert(tok.parse().unwrap(), thr);
                    }
                }

                let res = tracker.claim_rewards(&user, |tok, usdc_wei| {
                    assert_eq!(usdc_wei, CLAIM_REWARD_MIN_USDC_WEI, "claim: {label}");
                    *thresholds.get(&tok).expect("threshold entry")
                });

                let expected_claimed: Vec<(usize, u64)> = if f[6] == "none" {
                    Vec::new()
                } else {
                    f[6].split(';')
                        .map(|r| {
                            let (t, a) = r.split_once(':').unwrap();
                            (t.parse().unwrap(), a.parse().unwrap())
                        })
                        .collect()
                };

                match res {
                    Ok(claimed) => {
                        assert_eq!(expected_status, 0x1a2, "claim: {label}");
                        assert_eq!(claimed, expected_claimed, "claim: {label}");
                    }
                    Err(err) => {
                        assert_eq!(err.status_word(), Some(expected_status), "claim: {label}");
                        assert!(expected_claimed.is_empty(), "claim: {label}");
                    }
                }

                if present {
                    let mut expected_after = BTreeMap::<usize, (u64, u64)>::new();
                    if f[7] != "none" {
                        for row in f[7].split(';') {
                            let p: Vec<&str> = row.split(':').collect();
                            expected_after.insert(
                                p[0].parse().unwrap(),
                                (p[1].parse().unwrap(), p[2].parse().unwrap()),
                            );
                        }
                    }
                    let got_after: BTreeMap<usize, (u64, u64)> = tracker.user_states[&user]
                        .token_states
                        .iter()
                        .map(|(&t, s)| (t, (s.unclaimed_rewards, s.claimed_rewards)))
                        .collect();
                    assert_eq!(got_after, expected_after, "claim after: {label}");
                }
                claim_count += 1;
            }
            "scale" => {
                assert_eq!(f.len(), 13, "{line}");
                let label = f[1];
                let opt = |s: &str| -> Option<u64> {
                    if s == "-" { None } else { Some(s.parse().unwrap()) }
                };
                let rec = FeeDistributionRecord {
                    primary: opt(f[2]).map(|amt| (addr_a, amt)),
                    secondary: opt(f[3]).map(|tot| (Vec::new(), tot, addr_b)),
                    gross: f[4].parse().unwrap(),
                    rebate: f[5].parse().unwrap(),
                    protocol: f[6].parse().unwrap(),
                };
                let res = rec.scale_x100();
                if f[7] == "ok" {
                    let scaled = res.unwrap_or_else(|e| panic!("scale {label}: {e:?}"));
                    assert_eq!(scaled.primary.map(|(_, a)| a), opt(f[8]), "scale {label}");
                    assert_eq!(
                        scaled.secondary.as_ref().map(|(_, t, _)| *t),
                        opt(f[9]),
                        "scale {label}"
                    );
                    assert_eq!(scaled.gross, f[10].parse::<u64>().unwrap(), "scale {label}");
                    assert_eq!(scaled.rebate, f[11].parse::<u64>().unwrap(), "scale {label}");
                    assert_eq!(
                        scaled.protocol,
                        f[12].parse::<u64>().unwrap(),
                        "scale {label}"
                    );
                } else {
                    assert_eq!(f[7], "overflow", "scale {label}");
                    assert!(res.is_err(), "scale {label}: expected overflow");
                }
                scale_count += 1;
            }
            kind => panic!("unexpected row kind {kind}"),
        }
    }

    assert_eq!((ref_count, claim_count, scale_count), (14, 11, 13));
}
