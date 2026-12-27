// SPDX-License-Identifier: MIT
//! RE-010 #3924. Compare the complete claim handler's visible writes and events.
use super::*;
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use node115_fees::credit::FeeCell;

const CASES: &str = include_str!("../../../../../research/work-items/RE-010-i3924-claim-rewards-block/results.tsv");
const TIME: u64 = START + 1_234;

fn rows(text: &str) -> impl Iterator<Item = [u64; 5]> + '_ {
    text.split(';').filter(|v| *v != "-").map(|v| {
        v.split(',')
            .map(|w| w.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    })
}

fn token(name: &str, sz_decimals: u8, wei_decimals: u8) -> SpotTokenSpec {
    SpotTokenSpec {
        name: name.into(),
        sz_decimals,
        wei_decimals,
    }
}

fn run(
    ledgers: &mut Ledgers,
    user: Address,
    nonce: u64,
    events: &mut Vec<ClaimEvent>,
) -> Result<Vec<ActionResult>, String> {
    let action = Planned {
        multi_sig: None,
        broadcaster: None,
        context: ActionContext {
            chain: ChainSelector::Testnet,
            nonce,
            vault_address: None,
            expires_after: None,
        },
        signer: Ok(user),
        known_user: true,
        named: None,
        step: Step::ClaimRewards,
    };
    Plan {
        chain: ChainName::Testnet,
        time_ms: TIME,
        sub_ms_ns: 0,
        bundles: Vec::new(),
        actions: vec![action],
    }
    .run_with_claims(ledgers, (1, 1), events)
}

#[test]
fn claims_match_all_six_paths_down_to_the_event_quantity_bits() {
    let mut counts = [0; 4];
    for line in CASES.lines().skip(1) {
        let f: [&str; 8] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let mut ledger = with_owner();
        ledger.spot.tokens = vec![
            token("ZERO", 2, f[3].parse().unwrap()),
            token("ONE", 3, 6),
            token("ALT", 2, 4),
            token("HYPE", 2, 4),
            token("BIG", 0, 19),
            token("TINY", 0, 0),
        ];
        if rows(f[1]).count() == 40 {
            ledger.spot.tokens.resize(40, token("STD", 2, 8));
        }
        ledger.claims.values.insert(USER, f[2].parse().unwrap());
        ledger.claims.prices.entry = [(2, 200), (3, 0), (5, 1)].into();
        ledger.claims.prices.valuation = [(1, 12345), (2, 10000), (3, 10000), (5, 123)].into();
        if f[0] == "1" {
            ledger.referral_links.users.entry(USER).or_default();
        }
        for [key, credit, claimed, total, entry_ntl] in rows(f[1]) {
            ledger.referral_links.fees.insert(
                (USER, key),
                FeeCell {
                    credit,
                    net_fee: 71,
                    ..Default::default()
                },
            );
            if claimed != 0 {
                ledger.claims.claimed.insert((USER, key), claimed);
            }
            ledger.spot.user_states.entry(USER).or_default().insert(
                key as usize,
                SpotBalance {
                    total,
                    hold: 0,
                    entry_ntl,
                },
            );
        }
        let before = ledger.referral_links.users.clone();
        let mut events = Vec::new();
        let result = run(&mut ledger, USER, TIME, &mut events).unwrap();
        let expected = match f[4] {
            "1a2" => {
                counts[0] += 1;
                APPLIED
            }
            "aa" => {
                counts[1] += 1;
                ActionResult::Rejected(0xaa)
            }
            "ab" => {
                counts[2] += 1;
                ActionResult::Rejected(0xab)
            }
            _ => panic!("{line}"),
        };
        assert_eq!(result, [expected], "{line}");
        assert_eq!(ledger.replay.charged(&USER), 1);
        let restored = Ledgers::decode(ChainName::Testnet, &ledger.encode()).unwrap();
        assert_eq!(restored.claims, ledger.claims);
        assert_eq!(restored.referral_links.users, before);
        for state in [&ledger, &restored] {
            assert_eq!(state.claims.values[&USER], f[6].parse::<i64>().unwrap(), "{line}");
            for [k, pending, claimed, total, entry] in rows(f[5]) {
                let cell = &state.referral_links.fees[&(USER, k)];
                assert_eq!((cell.credit, cell.net_fee), (pending, 71), "{line}");
                assert_eq!(
                    state.claims.claimed.get(&(USER, k)).copied().unwrap_or(0),
                    claimed,
                    "{line}"
                );
                let b = &state.spot.user_states[&USER][&(k as usize)];
                assert_eq!((b.total, b.hold, b.entry_ntl), (total, 0, entry), "{line}");
            }
        }
        let expected: Vec<_> = f[7].split(';').filter(|s| *s != "-").collect();
        assert_eq!(events.len(), expected.len(), "{line}");
        for (event, text) in events.iter().zip(expected) {
            let [k, name, bits]: [&str; 3] = text.split(',').collect::<Vec<_>>().try_into().unwrap();
            assert!(ledger.claims.claimed.contains_key(&(USER, k.parse().unwrap())));
            assert_eq!(event.recipients, [USER]);
            assert_eq!(event.label, name, "{line}");
            assert_eq!(event.quantity.to_bits(), bits.parse::<u64>().unwrap(), "{line}");
            assert_eq!(event.tag(), (1 << 63) + 17);
            assert_eq!(event.context, [0; 32]);
            assert_eq!(
                event.state_bytes,
                [16588825_u32, 1, 234000000].map(u32::to_le_bytes).concat().as_slice()
            );
            counts[3] += 1;
        }
    }
    assert_eq!(counts, [115, 8, 8, 332]);
}

#[test]
fn fill_pays_a_claim_in_the_same_block_then_the_credit_is_spent() {
    let mut ledger = traded();
    ledger.spot.tokens.push(token("USDC", 2, 8));
    let trading = ledger.perps.trading.as_mut().unwrap();
    trading.terms.fee_rates = [0.0005, 0.0];
    ledger.referral_links.terms.bucket_millis = 86_400_000;
    ledger.referral_links.terms.referrer_keep = 0.25;
    let rows = vec![
        (OWNER, START + 2, Step::RegisterReferrer("Key".into())),
        (USER, START + 2, Step::SetReferrer("Key".into())),
        (OWNER, START + 3, Step::ClaimRewards),
        (USER, START + 3, order(true, 10_000, 1_000_000)),
        (OWNER, START + 4, Step::ClaimRewards),
        (OWNER, START + 5, Step::ClaimRewards),
    ];
    let results = at(&mut ledger, START, rows);
    assert_eq!(results[..3], [APPLIED, APPLIED, ActionResult::Rejected(0xaa)]);
    assert!(matches!(&results[3], ActionResult::Placed(rows) if rows[0].is_ok()));
    assert_eq!(results[4..], [APPLIED, ActionResult::Rejected(0xaa)]);
    assert_eq!(ledger.claims.claimed[&(OWNER, 0)], 125_000_000);
    assert_eq!(ledger.claims.values[&OWNER], 125);
    assert_eq!(ledger.spot.user_states[&OWNER][&0].total, 125_000_000);
    assert_eq!(ledger.referral_links.fees[&(USER, 0)].primary_paid, 125_000_000);
    assert_eq!(
        stored(&mut ledger, OWNER, START, [Step::ClaimRewards]),
        [ActionResult::Rejected(0xaa)]
    );
    assert_eq!(ledger.spot.user_states[&OWNER][&0].total, 125_000_000);
}

#[test]
fn claim_suffix_refuses_duplicate_and_empty_claim_history() {
    use crate::ledgers::put;
    // The sections before the mark of `cumLedger`, which would follow them.
    let mut ledger = Ledgers { coverage: Default::default(), ..with_owner() };
    ledger.referral_links.terms.bucket_millis = 1000;
    let prefix = ledger.encode();
    let decode = |bytes: &[u8]| Ledgers::decode(ChainName::Testnet, bytes);
    assert_eq!(decode(&prefix).unwrap().claims, Claims::default());
    for (values, message) in [
        (vec![0], "zero cumulative reward"),
        (vec![2, 3], "ledger encoding is not canonical"),
    ] {
        let mut bad = prefix.clone();
        put(
            &mut bad,
            values
                .into_iter()
                .map(|v| ((USER, 0_u64), v as u64))
                .collect::<Vec<_>>(),
        );
        bad.extend([0; 3]);
        assert_eq!(decode(&bad).err().unwrap(), message);
    }
}

#[test]
fn claim_by_an_agent_pays_the_owner_but_charges_only_the_agent_nonce() {
    let mut ledger = with_owner();
    ledger.spot.tokens.push(token("USDC", 2, 8));
    at(&mut ledger, START, vec![(OWNER, START, approve(AGENT, None))]);
    for (user, credit) in [(OWNER, 100_000_000), (AGENT, 200_000_000)] {
        ledger.referral_links.fees.insert(
            (user, 0),
            FeeCell {
                credit,
                ..Default::default()
            },
        );
    }
    let mut events = Vec::new();
    assert_eq!(run(&mut ledger, AGENT, TIME, &mut events).unwrap(), [APPLIED]);
    assert_eq!(events[0].recipients, [OWNER]);
    assert_eq!(ledger.claims.claimed[&(OWNER, 0)], 100_000_000);
    assert!(!ledger.claims.claimed.contains_key(&(AGENT, 0)));
    assert_eq!(ledger.referral_links.fees[&(AGENT, 0)].credit, 200_000_000);
    assert_eq!(
        run(&mut ledger, AGENT, TIME, &mut events).unwrap(),
        [ActionResult::Rejected(0xcd)]
    );
    assert_eq!(
        run(&mut ledger, OWNER, TIME, &mut events).unwrap(),
        [ActionResult::Rejected(0xaa)]
    );
    assert_eq!(events.len(), 1);
}

#[test]
fn signed_claim_requires_a_known_account_and_refuses_a_named_account_before_replay() {
    let mut ledger = with_owner();
    let mut signature = [1; 65];
    signature[64] = 27;
    let body = L1Action::ClaimRewards {}.encode(ContainerMode::Map).unwrap();
    let record = SignedAction {
        signature,
        vault_address: Some(OWNER),
        action: &body,
        is_frontend: false,
        nonce: TIME,
        expires_after: None,
    };
    let bytes = encode_payload(TIME, &[record]).unwrap();
    let read = |l: &Ledgers| plan(&bytes, ChainName::Testnet, l).unwrap().unwrap();
    let first = read(&ledger);
    let user = first.actions[0].signer.unwrap();
    assert!(first.actions[0].known_user);
    assert_eq!(first.run(&mut ledger, 1).unwrap(), [UNKNOWN]);
    ledger.spot.user_states.entry(user).or_default();
    assert_eq!(
        read(&ledger).run(&mut ledger, 1).unwrap(),
        [ActionResult::Rejected(0x15)]
    );
    assert!(!ledger.replay.rings.contains_key(&user));
    assert!(ledger.claims.claimed.is_empty());
}
