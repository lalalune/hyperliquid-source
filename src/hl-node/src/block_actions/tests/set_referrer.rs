// SPDX-License-Identifier: MIT
//! RE-010 #3924. Offline observations from all six setReferrer paths.
use super::*;
use crate::trades::ReferralTerms;
use action_dispatch::set_referrer::User as ReferralUser;
use referral_code::Referrer;

const INPUTS: &str = include_str!("../../../../../research/work-items/RE-010-i3924-set-referrer-block/results.tsv");

fn link(code: &str) -> Step {
    Step::SetReferrer(code.into())
}

fn stamp(words: &str) -> BTreeMap<Address, [u32; 3]> {
    if words == "-" {
        return BTreeMap::new();
    }
    let values = words.split(',').map(|n| n.parse().unwrap()).collect::<Vec<_>>();
    [(USER, values.try_into().unwrap())].into()
}

fn users(state: &str) -> BTreeMap<Address, ReferralUser> {
    let referrer = match state {
        "0" => return BTreeMap::new(),
        "1" => None,
        "2" => Some(AGENT),
        "3" => Some(OWNER),
        _ => panic!("unknown fee user state"),
    };
    [(USER, ReferralUser { referrer })].into()
}

#[test]
fn assignment_matches_interpreted_results_and_partial_writes() {
    let mut count = 0;
    for row in INPUTS.lines().skip(1) {
        let f = row.split('\t').collect::<Vec<_>>();
        assert_eq!(f.len(), 17);
        let number = |i: usize| f[i].parse::<u64>().unwrap();
        let hex = f[0].strip_prefix('x').unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
        let code = String::from_utf8(bytes.collect()).unwrap();
        let mut ledgers = with_owner();
        let indexed = if f[1] == "0" { format!("{code}!") } else { code.clone() };
        let owner = if f[1] == "1" { USER } else { OWNER };
        ledgers.referrals.codes.insert(indexed, owner);
        let links = &mut ledgers.referral_links;
        links.users = users(f[2]);
        links.terms.bucket_millis = number(3);
        if f[1] == "3" {
            let history = if f[7] == "1" {
                stamp("16138282,0,1000000")
            } else {
                BTreeMap::new()
            };
            ledgers.referrals.referrers.insert(
                OWNER,
                Referrer {
                    code: code.clone(),
                    history,
                    bucket: number(4),
                    remaining: number(5),
                    configured_quota: number(6),
                },
            );
        }
        let mut expected = ledgers.referrals.clone();
        if let Some(profile) = expected.referrers.get_mut(&OWNER) {
            profile.bucket = number(14);
            profile.remaining = number(15);
            profile.history = stamp(f[16]);
        }
        let result = match (f[9], f[10]) {
            ("14", "0") => APPLIED,
            ("15", tag) => ActionResult::Rejected(u16::from_str_radix(tag, 16).unwrap()),
            _ => panic!("unknown response"),
        };
        let time = number(8);
        let actual = at(&mut ledgers, time, vec![(USER, time, link(&code))]);
        assert_eq!(actual, [result], "{row}");
        assert_eq!(ledgers.replay.charged(&USER), 1);
        let restored = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        for state in [&ledgers, &restored] {
            assert_eq!(state.referral_links.users, users(f[13]), "{row}");
            assert_eq!(state.referral_links.terms.bucket_millis, number(3));
            assert_eq!(state.referrals, expected, "{row}");
        }
        count += 1;
    }
    assert_eq!(count, 114);
}

#[test]
fn signed_assignment_checks_the_caller_and_the_payload_before_code_lookup() {
    let mut ledgers = with_owner();
    let mut signature = [1; 65];
    signature[64] = 27;
    let body = L1Action::SetReferrer { code: "missing" }
        .encode(ContainerMode::Map)
        .unwrap();
    let encode = |vault_address| {
        let action = SignedAction {
            signature,
            vault_address,
            action: &body,
            is_frontend: false,
            nonce: START,
            expires_after: None,
        };
        encode_payload(START, &[action]).unwrap()
    };
    for named in [Some(OWNER), None] {
        let bytes = encode(named);
        let read = |ledgers: &Ledgers| plan(&bytes, ChainName::Testnet, ledgers).unwrap().unwrap();
        let first = read(&ledgers);
        let user = first.actions[0].signer.unwrap();
        assert!(first.actions[0].known_user);
        assert_eq!(first.run(&mut ledgers, 1).unwrap(), [UNKNOWN]);
        ledgers.spot.user_states.entry(user).or_default();
        let tag = if named.is_some() { 0x15 } else { 0xa6 };
        assert_eq!(
            read(&ledgers).run(&mut ledgers, 1).unwrap(),
            [ActionResult::Rejected(tag)]
        );
        assert_eq!(ledgers.replay.rings.contains_key(&user), named.is_none());
        assert!(ledgers.referral_links.users.is_empty());
    }
    let mut malformed = encode(None);
    let key = malformed.windows(5).position(|w| w == b"\xa4code").unwrap();
    malformed[key + 4] = b'x';
    assert_eq!(
        plan(&malformed, ChainName::Testnet, &ledgers).unwrap_err(),
        "action 0: malformed"
    );
}

#[test]
fn assigned_in_this_block_the_user_pays_a_discounted_fee_and_credits_the_owner() {
    let mut ledgers = traded();
    let trading = ledgers.perps.trading.as_mut().unwrap();
    trading.terms.fee_rates = [0.0005, 0.0];
    let mut tiers = FeeTiers::default();
    tiers.referral_discount = 0.25;
    trading.fee_tiers = Some(tiers);
    let terms = ReferralTerms {
        bucket_millis: 86_400_000,
        referrer_keep: 0.25,
    };
    ledgers.referral_links.terms = terms;
    let rows = vec![
        (OWNER, START + 2, Step::RegisterReferrer("Key".into())),
        (USER, START + 2, link("key")),
        (USER, START + 3, link("Key")),
        (USER, START + 4, order(true, 10_000, 1_000_000)),
    ];
    let results = at(&mut ledgers, START, rows);
    assert_eq!(results[..3], [APPLIED, ActionResult::Rejected(0xa6), APPLIED]);
    assert!(
        matches!(&results[3], ActionResult::Placed(rows) if rows[0].is_ok()),
        "{results:?}"
    );
    // 10^10 * 0.0005 * 0.75, then the referral payment of 25%. Both
    // amounts are scaled by 100 before the token ledger distribution.
    let charge = |user| {
        ledgers
            .referral_links
            .fees
            .iter()
            .find(|((u, _), _)| *u == user)
            .unwrap()
            .1
    };
    assert_eq!(charge(USER).net_fee, 375_000_000);
    assert_eq!(charge(USER).primary_paid, 93_750_000);
    assert_eq!(charge(OWNER).credit, 93_750_000);
    assert_eq!(ledgers.referrals.volume_rows[&USER].values().sum::<u64>(), 101_000_000);
    let fees = ledgers.referral_links.fees.clone();
    let history = ledgers.referrals.referrers[&OWNER].clone();
    assert_eq!(history.remaining, 999);
    assert_eq!(
        stored(&mut ledgers, USER, START, [link("Key")]),
        [ActionResult::Rejected(0xa3)]
    );
    assert_eq!(ledgers.referral_links.terms, terms);
    assert_eq!(ledgers.referral_links.fees, fees);
    assert_eq!(ledgers.referrals.referrers[&OWNER], history);
    let links = &ledgers.referral_links;
    for (amount, rate) in [(2_499_999_999, 0.25), (2_500_000_000, 0.0), (u64::MAX - 1, 0.0)] {
        ledgers
            .referrals
            .volume_rows
            .insert(USER, [(0, amount - 1), (5, 1)].into());
        assert_eq!(links.active_discount(&USER, &ledgers.referrals, 0.25), rate);
        assert_eq!(links.active_discount(&OWNER, &ledgers.referrals, 0.25), 0.0);
    }
}

#[test]
fn exhausted_quota_leaves_an_unlinked_user_who_can_retry_in_the_next_bucket() {
    let mut ledgers = with_owner();
    let period = 1_000;
    let bucket = START / period;
    ledgers.referral_links.terms.bucket_millis = period;
    ledgers.referrals.codes.insert("Key".into(), OWNER);
    ledgers.referrals.referrers.insert(
        OWNER,
        Referrer {
            code: "Key".into(),
            history: BTreeMap::new(),
            bucket,
            remaining: 0,
            configured_quota: 1_001,
        },
    );
    assert_eq!(
        stored(&mut ledgers, USER, START + 999, [link("Key")]),
        [ActionResult::Rejected(0xa5)]
    );
    assert_eq!(ledgers.referral_links.users, users("1"));
    assert!(ledgers.referrals.referrers[&OWNER].history.is_empty());
    assert_eq!(stored(&mut ledgers, USER, START + 1_000, [link("Key")]), [APPLIED]);
    assert_eq!(ledgers.referral_links.users, users("3"));
    let profile = &ledgers.referrals.referrers[&OWNER];
    assert_eq!((profile.bucket, profile.remaining), (bucket + 1, 1_000));
    assert_eq!(profile.history, stamp("16588825,1,0"));
}

#[test]
fn registration_only_checkpoint_accepts_new_links_and_refuses_corrupt_payment_rows() {
    use crate::ledgers::put;
    // The sections before the mark of `cumLedger`, which would follow them.
    let mut ledgers = Ledgers { coverage: Default::default(), ..with_owner() };
    ledgers.referrals.codes.insert("Key".into(), OWNER);
    let prefix = ledgers.encode();
    let decode = |bytes: &[u8]| Ledgers::decode(ChainName::Testnet, bytes);
    let old = decode(&prefix).unwrap();
    assert!(old.referral_links.users.is_empty());
    assert_eq!(old.referral_links.terms, ReferralTerms::default());
    ledgers.referral_links.users = users("3");
    let valid = ledgers.encode();
    assert!(valid.starts_with(&prefix));
    assert!(decode(&valid[..valid.len() - 1]).is_err());
    let mut corrupt = prefix.clone();
    put(&mut corrupt, (0_u64, 0_u64));
    put(&mut corrupt, vec![(USER, None), (USER, Some(OWNER))]);
    corrupt.push(0);
    assert_eq!(decode(&corrupt).err().unwrap(), "ledger encoding is not canonical");

    let mut corrupt = prefix;
    put(&mut corrupt, (0_u64, 0_u64));
    put(&mut corrupt, vec![(USER, Some(OWNER))]);
    put(&mut corrupt, vec![((USER, 0_u64), (0_u64, 0_u64, (0_u64, 0_u64)))]);
    assert_eq!(decode(&corrupt).err().unwrap(), "empty referral payment row");
}
