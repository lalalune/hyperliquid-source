// SPDX-License-Identifier: MIT
//! Replays the node #115 register_referrer 0x3c193d0 vectors interpreted by
//! research/work-items/RE-004-i3913-register-referrer-emulation/verify.py
//! (target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
//! through `FeeLifecycleTracker::register_referrer`. The tracker keys one record by its
//! code, so only cases whose code index and referrer records agree before and after are
//! representable; the others are counted and skipped.
use node115_fees::{
    BaseFeeRates, FeeLifecycleTracker, FeeSchedule, OK_STATUS_WORD, ReferrerBucketState,
    UserAddress, UserRewardEntry,
};
use std::collections::{BTreeMap, BTreeSet};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-004-i3913-register-referrer-emulation/vectors.tsv"
);

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn address(s: &str) -> UserAddress {
    hex(s).try_into().expect("20-byte address")
}

fn code(s: &str) -> String {
    String::from_utf8(hex(s.strip_prefix('x').expect("x prefix"))).expect("UTF-8 code")
}

fn rows(s: &str) -> Vec<Vec<&str>> {
    if s == "-" {
        return Vec::new();
    }
    s.split(';').map(|row| row.split('/').collect()).collect()
}

/// The code-keyed records for a referrer/code-index pair, or `None` when the pair is not a
/// one-to-one match between each record's code and the index.
fn records(referrers: &str, codes: &str) -> Option<BTreeMap<String, ReferrerBucketState>> {
    let index: BTreeMap<String, UserAddress> = rows(codes)
        .into_iter()
        .map(|v| (code(v[0]), address(v[1])))
        .collect();
    let mut out = BTreeMap::new();
    for v in rows(referrers) {
        let (user, code) = (address(v[0]), code(v[1]));
        if index.get(&code) != Some(&user) {
            return None;
        }
        let state = ReferrerBucketState {
            referrer: user,
            last_bucket: v[3].parse().unwrap(),
            remaining_in_bucket: v[2].parse().unwrap(),
            custom_bucket_limit: v[4].parse().unwrap(),
            referred_users: BTreeSet::new(),
        };
        if out.insert(code, state).is_some() {
            return None;
        }
    }
    (out.len() == index.len()).then_some(out)
}

fn tracker() -> FeeLifecycleTracker {
    let schedule = FeeSchedule {
        rates: BaseFeeRates {
            perp_cross: 0.00045,
            perp_add: 0.00015,
            spot_cross: 0.0007,
            spot_add: 0.0004,
        },
        vip_tiers: vec![],
        mm_tiers: vec![],
        referral_discount: 0.04,
        referrer_keep: 0.1,
        destination: [1; 20],
        extra_destination_fractions: vec![],
        stake_discount_tiers: vec![],
        weigh_spot_volume_double: false,
    };
    FeeLifecycleTracker::new(schedule, 86_400_000)
}

#[test]
fn interpreted_target_vectors_replay_through_the_lifecycle_tracker() {
    let (mut replayed, mut skipped, mut modified) = (0, 0, 0);
    let mut by_status = BTreeMap::new();
    for line in VECTORS.lines().filter(|l| l.starts_with("case\t")) {
        let f: Vec<&str> = line.split('\t').collect();
        let label = f[1];
        let (Some(before), Some(after)) = (records(f[7], f[8]), records(f[10], f[11])) else {
            skipped += 1;
            continue;
        };
        let user = address(f[3]);
        let mut t = tracker();
        t.code_to_referrer = before;
        if f[6] != "-" {
            let state = t.user_states.entry(user).or_default();
            for (i, v) in f[6].split(',').filter(|v| !v.is_empty()).enumerate() {
                state.token_states.insert(
                    i,
                    UserRewardEntry {
                        cum_raw_vlm: v.parse().unwrap(),
                        ..UserRewardEntry::default()
                    },
                );
            }
        }
        let modify = f[2] != "0";
        let got = t.register_referrer(user, &code(f[4]), f[5].parse().unwrap(), modify);
        let word = match got {
            Ok(()) => OK_STATUS_WORD,
            Err(error) => error.status_word().expect("mapped status"),
        };
        assert_eq!(
            word,
            u16::from_str_radix(f[9], 16).unwrap(),
            "{label}: status"
        );
        assert_eq!(t.code_to_referrer, after, "{label}: records");
        *by_status.entry(word).or_insert(0) += 1;
        replayed += 1;
        modified += usize::from(modify && word == OK_STATUS_WORD);
    }
    assert_eq!((replayed, skipped), (REPLAYED, 213 - REPLAYED));
    assert!(modified > 0, "a modify-mode replacement is replayed");
    for status in [0x1a2, 0xa4, 0xa7, 0xa8, 0xa9] {
        assert!(
            by_status.contains_key(&status),
            "status {status:#x} is replayed"
        );
    }
}

const REPLAYED: usize = 65;
