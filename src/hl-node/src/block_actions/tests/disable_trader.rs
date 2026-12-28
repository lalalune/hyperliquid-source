//! RE-010 #3924. Restrictions written by arm 85 are visible to the next wrapper.
use super::*;
use node115_staking::link_staking_state::Link;

const CASES: &str = include_str!("../../../../../research/work-items/RE-010-i3924-disable-trader-block/results.tsv");
const GATES: &str = include_str!("../../../../../research/work-items/RE-010-i3924-disable-trader-block/gates.tsv");
const BLOCKED: ActionResult = ActionResult::Rejected(0x120);

fn key(n: u8) -> Address {
    let mut address = std::array::from_fn(|i| i as u8 + 1);
    address[19] = n;
    address
}

fn keys(s: &str) -> BTreeSet<Address> {
    s.split(',')
        .filter(|&n| n != "-")
        .map(|n| key(n.parse().unwrap()))
        .collect()
}

#[test]
fn disable_and_repeat_match_six_entries_in_both_link_layouts() {
    let mut counts = [0; 2];
    for line in CASES.lines().skip(1) {
        let [tag, mismatch, trader, before, status, _, after, _]: [&str; 8] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        ledgers.restricted = keys(before);
        let trader = key(trader.parse().unwrap());
        let caller = key(250);
        if tag != "-1" {
            let tag = tag.parse().unwrap();
            let mut peer = caller;
            if mismatch != "-1" {
                peer[mismatch.parse::<usize>().unwrap()] ^= 1;
            }
            ledgers.staking_links.insert(trader, Link { tag, peer });
            if tag != 0 {
                ledgers.staking_links.insert(
                    peer,
                    Link {
                        tag: 3 - tag,
                        peer: trader,
                    },
                );
            }
        }
        let links = ledgers.staking_links.clone();
        let reply = match status {
            "1a2" => APPLIED,
            "16f" => ActionResult::Rejected(0x16f),
            _ => panic!("{line}"),
        };
        counts[usize::from(reply != APPLIED)] += 1;
        let disable = || (caller, Step::DisableTradingUser(trader));
        assert_eq!(
            steps(&mut ledgers, vec![disable(), disable()]),
            [reply.clone(), reply],
            "{line}"
        );
        let restored = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        assert_eq!(restored.staking_links, links, "{line}");
        assert_eq!(restored.restricted, keys(after), "{line}");
    }
    assert_eq!(counts, [27, 32]);
}

#[test]
fn a_finalized_peer_can_restrict_the_trader_in_the_same_block() {
    let mut ledgers = with_owner();
    ledgers.withdrawals.user_balances.insert(USER, 0);
    let rows = vec![
        (
            OWNER,
            Step::LinkStakingUser {
                user: USER,
                is_finalize: false,
            },
        ),
        (USER, Step::DisableTradingUser(OWNER)),
        (
            USER,
            Step::LinkStakingUser {
                user: OWNER,
                is_finalize: true,
            },
        ),
        (OWNER, Step::Noop),
        (USER, Step::DisableTradingUser(OWNER)),
        (OWNER, Step::Noop),
        (OWNER, Step::DisableTradingUser(USER)),
        (USER, Step::DisableTradingUser(OWNER)),
    ];
    assert_eq!(
        steps(&mut ledgers, rows),
        [
            APPLIED,
            ActionResult::Rejected(0x16f),
            APPLIED,
            ActionResult::Noop,
            APPLIED,
            BLOCKED,
            BLOCKED,
            APPLIED
        ]
    );
    assert_eq!(ledgers.restricted, [OWNER].into());
    assert_eq!(ledgers.staking_links[&OWNER], Link { tag: 1, peer: USER });
    assert_eq!(ledgers.staking_links[&USER], Link { tag: 2, peer: OWNER });
}

#[test]
fn restriction_uses_the_account_but_the_nonce_belongs_to_the_agent() {
    let mut ledgers = traded();
    let sub = sub_account(0, START);
    let agent = [0x0a; 20]; // An unused key, distinct from the funded accounts.
    let actions = [create("a"), approve(agent, None)];
    assert_eq!(
        stored(&mut ledgers, OWNER, START, actions),
        [ActionResult::SubAccountCreated(sub), APPLIED]
    );
    ledgers.restricted.insert(OWNER);
    let now = START + 11_000;
    let rows = vec![
        (agent, now, None, Step::BigBlocks(Some(true))),
        (agent, now, None, Step::BigBlocks(Some(true))),
        (OWNER, now, Some((sub, 28)), Step::DustingOptOut(true)),
        (agent, now + 1, Some((sub, 28)), Step::DustingOptOut(true)),
        (USER, now, None, Step::BigBlocks(Some(true))),
    ];
    assert_eq!(
        named_at(&mut ledgers, now, rows).unwrap(),
        [BLOCKED, ActionResult::Rejected(0xcd), BLOCKED, BLOCKED, APPLIED]
    );
    assert!(ledgers.spot.spot_dusting_opted_out_users.is_empty());
    assert_eq!(ledgers.settings.big_block_users, [USER].into());
}

#[test]
fn lookup_checks_the_source_and_at_most_two_leaders_before_sub_account_fallback() {
    let mut ledgers = traded();
    let sub = sub_account(0, START);
    assert_eq!(
        stored(&mut ledgers, OWNER, START, [create("a")]),
        [ActionResult::SubAccountCreated(sub)]
    );
    ledgers.restricted.insert(OWNER);
    let [a, b, c] = [key(101), key(102), key(103)];
    for (vault, leader) in [(a, OWNER), (b, a), (c, b)] {
        ledgers.vaults.insert(vault, leader, "test", false);
    }
    let run = |ledgers: &mut Ledgers, users: &[Address]| {
        steps(ledgers, users.iter().map(|&user| (user, Step::Noop)).collect())
    };
    assert_eq!(
        run(&mut ledgers, &[OWNER, a, b, c, sub]),
        [BLOCKED, BLOCKED, BLOCKED, ActionResult::Noop, BLOCKED]
    );
    // Artificially conflicting indices distinguish priority and the original-key check.
    ledgers.vaults.insert(sub, USER, "test", false);
    ledgers.vaults.insert(OWNER, USER, "test", false);
    assert_eq!(run(&mut ledgers, &[sub, OWNER]), [ActionResult::Noop, BLOCKED]);
}

fn orders(index: usize, flags: &str) -> Step {
    let flags = match flags {
        "-" => String::new(),
        s if s.starts_with("0x") => "0".repeat(s[2..].parse().unwrap()),
        s => s.to_owned(),
    };
    let rows: Vec<_> = flags
        .bytes()
        .map(|flag| Order {
            asset: 0,
            is_buy: true,
            price: Quantity::from_atoms(90_000_000).unwrap(),
            size: Quantity::from_atoms(1_000_000_000).unwrap(),
            reduce_only: flag == b'1',
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: None,
        })
        .collect();
    if index == 14 {
        return Step::Order(perp_ledger::batch(&rows, Grouping::Na, None).unwrap());
    }
    let changes: Vec<_> = rows
        .into_iter()
        .map(|order| Modification {
            oid: OrderId::Numeric(999),
            order,
        })
        .collect();
    Step::Modify(modify::Request::new(&changes, false, index == 2).unwrap())
}

#[test]
fn reducing_and_length_decisions_match_the_outer_entries() {
    let mut count = 0;
    for line in GATES.lines().skip(1) {
        let [index, _, flags, relation, central, _, _]: [&str; 7] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        if relation != "direct" {
            continue;
        }
        let index = index.parse().unwrap();
        let make = || match index {
            2 | 12 | 14 => orders(index, flags),
            3 => Step::Cancel(vec![(0, OrderId::Numeric(999))]),
            4 => Step::Cancel(vec![(0, OrderId::Client([9; 16]))]),
            18 => Step::ScheduleCancel(None),
            _ => unreachable!(),
        };
        if !matches!(index, 2 | 3 | 4 | 12 | 14 | 18) {
            continue;
        }
        let mut ledgers = traded();
        ledgers.restricted.insert(OWNER);
        let actual = steps(&mut ledgers, vec![(OWNER, make())]);
        match central {
            "120" => assert_eq!(actual, [BLOCKED], "{line}"),
            "158" => assert_eq!(actual, [ActionResult::Rejected(0x158)], "{line}"),
            _ => {
                // A next-call address establishes admission only. Compare
                // downstream replies with the same unrestricted local action.
                assert_ne!(actual, [BLOCKED], "{line}");
                assert_eq!(actual, steps(&mut traded(), vec![(OWNER, make())]), "{line}");
            }
        }
        count += 1;
    }
    assert_eq!(count, 19);
}

#[test]
fn restrictions_must_be_complete_sorted_and_unique_on_restore() {
    // The sections before the mark of `cumLedger`, which would follow them.
    let mut ledgers = Ledgers { coverage: Default::default(), ..with_owner() };
    let old = ledgers.encode();
    let decode = |bytes: &[u8]| Ledgers::decode(ChainName::Testnet, bytes);
    assert!(decode(&old).unwrap().restricted.is_empty());
    ledgers.restricted = [key(1), key(2)].into();
    let bytes = ledgers.encode();
    let start = bytes.len() - 40;
    assert_eq!(&bytes[start..], [key(1), key(2)].concat());
    assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    for second in [0, 1] {
        let mut bad = bytes.clone();
        bad[start + 20..].copy_from_slice(&key(second));
        assert!(decode(&bad).is_err());
    }
    ledgers.restricted.clear();
    assert_eq!(ledgers.encode(), old);
}
