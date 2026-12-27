//! RE-010 #3924. The six admission and nested entry paths agree on each row.
use super::*;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use node115_fees::selection::StakeRow;
use node115_staking::delegation::UserDelegation;
use node115_staking::link_staking_state::{Error, Link};

const CASES: &str = include_str!("../../../../../research/work-items/RE-010-i3924-link-staking-block/results.tsv");

fn key(n: u8) -> Address {
    let mut address = std::array::from_fn(|i| i as u8 + 1);
    address[19] = n;
    address
}

fn links(s: &str) -> BTreeMap<Address, Link> {
    s.split(';')
        .filter(|&row| row != "-")
        .map(|row| {
            let [user, tag, peer]: [u8; 3] = row
                .split(',')
                .map(|n| n.parse().unwrap())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();
            (key(user), Link { tag, peer: key(peer) })
        })
        .collect()
}

fn step(user: Address, is_finalize: bool) -> Step {
    Step::LinkStakingUser { user, is_finalize }
}

#[test]
fn request_and_finalize_match_the_six_entries() {
    let mut counts = [0; 2];
    for (i, line) in CASES.lines().skip(1).enumerate() {
        let f: [&str; 9] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let mut ledgers = Ledgers::new(ChainName::Testnet);
        let caller = key(f[0].parse().unwrap());
        let peer = key(f[1].parse().unwrap());
        let mode = f[2].parse().unwrap();
        let balances = &mut ledgers.withdrawals.user_balances;
        for row in f[3].split(';').filter(|&s| s != "-") {
            let (who, amount) = row.split_once(',').unwrap();
            balances.insert(key(who.parse().unwrap()), amount.parse().unwrap());
        }
        let original = balances.clone();
        ledgers.staking_links = links(f[4]);
        let mut map = ledgers.staking_links.clone();
        let expected = links(f[7]);
        // The signed block reports the error word. Check the inner reason separately.
        let reason = match f[6] {
            "-" => Ok(()),
            "Staking user has no staked HYPE" => Err(Error::NoStakedKey),
            "Cannot link a staking user to itself" => Err(Error::SameKey),
            "Trading user already has a link established" => Err(Error::TradingAlreadyLinked),
            "Staking user already has a link established" => Err(Error::StakingAlreadyLinked),
            "Trading user must request before staking user" => Err(Error::PendingRequestRequired),
            other => panic!("unexpected diagnostic {other}"),
        };
        let result = action_dispatch::accounts::apply_staking_link(&mut map, balances, caller, peer, mode);
        assert_eq!(result, reason, "case {i}");
        assert_eq!(map, expected);
        let reply = match f[5] {
            "1a2" => APPLIED,
            "16f" => ActionResult::Rejected(0x16f),
            other => panic!("unexpected status {other}"),
        };
        counts[usize::from(result.is_err())] += 1;
        assert_eq!(
            stored(&mut ledgers, caller, START, [step(peer, mode == 1)]),
            [reply],
            "case {i}"
        );
        let restored = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        assert_eq!(restored.staking_links, expected, "case {i}");
        assert_eq!(restored.withdrawals.user_balances, original);
    }
    assert_eq!(counts, [28, 122]);
}

#[test]
fn a_competing_request_does_not_replace_a_completed_link() {
    let mut ledgers = with_owner();
    ledgers.withdrawals.user_balances.insert(USER, 0);
    let actions = vec![
        (OWNER, step(USER, false)),
        (AGENT, step(USER, false)),
        (USER, step(OWNER, true)),
        (USER, step(AGENT, true)),
        (AGENT, step(USER, false)),
    ];
    let rejected = ActionResult::Rejected(0x16f);
    assert_eq!(
        steps(&mut ledgers, actions),
        [APPLIED, APPLIED, APPLIED, rejected.clone(), rejected]
    );
    let restored = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
    assert_eq!(restored.staking_links[&AGENT], Link { tag: 0, peer: USER });
    assert_eq!(restored.staking_links[&OWNER], Link { tag: 1, peer: USER });
    assert_eq!(restored.staking_links[&USER], Link { tag: 2, peer: OWNER });
}

#[test]
fn only_the_next_fee_selection_reassigns_the_stake() {
    let mut ledgers = traded();
    let row = StakeRow {
        bps_of_max_supply_staked: 0.0,
        discount: 0.0,
    };
    ledgers.perps.trading.as_mut().unwrap().fee_tiers = Some(FeeTiers::new([0.0; 2], vec![], vec![], vec![row]));
    ledgers.spot.tokens.push(SpotTokenSpec {
        name: "HYPE".into(),
        sz_decimals: 2,
        wei_decimals: 8,
    });
    ledgers
        .spot
        .token_to_max_supply
        .insert(native_token(&ledgers.spot).unwrap(), 1);
    ledgers.withdrawals.user_balances.insert(USER, 0);
    for (user, amount) in [(OWNER, 10_000_000_000_000), (USER, 70_000_000_000_000)] {
        let entry = UserDelegation {
            amount,
            locked_until: staking_time(START).unwrap(),
        };
        ledgers
            .delegations
            .user_delegations
            .entry(user)
            .or_default()
            .insert(AGENT, entry);
    }
    let levels = |l: &Ledgers| {
        let t = l.perps.trading.as_ref().unwrap();
        let tiers = t.fee_tiers.as_ref().unwrap();
        [OWNER, USER].map(|user| {
            let reply = tiers
                .user_fees(t.base_rates(), &user, &[], fee_tiers::day(l.replay.time_ms), &l.spot_trades)
                .unwrap();
            reply.active_staking_discount.bps_of_max_supply
        })
    };
    let time = ledgers.replay.time_ms + 60_000;
    assert_eq!(stored(&mut ledgers, OWNER, time, [step(USER, false)]), [APPLIED]);
    assert_eq!(levels(&ledgers), [1.0, 7.0]);
    assert_eq!(
        stored(&mut ledgers, USER, time + 60_000, [step(OWNER, true)]),
        [APPLIED]
    );
    assert_eq!(levels(&ledgers), [1.0, 7.0]);
    assert_eq!(
        stored(&mut ledgers, OWNER, time + 120_000, [Step::Noop]),
        [ActionResult::Noop]
    );
    assert_eq!(levels(&ledgers), [7.0, 0.0]);
}

#[test]
fn restore_refuses_corrupt_link_rows() {
    let mut ledgers = Ledgers::new(ChainName::Testnet);
    let old = ledgers.encode();
    assert!(
        Ledgers::decode(ChainName::Testnet, &old)
            .unwrap()
            .staking_links
            .is_empty()
    );
    ledgers.staking_links.insert(OWNER, Link { tag: 0, peer: USER });
    let bytes = ledgers.encode();
    let mut prefix = bytes.clone();
    prefix.truncate(bytes.len() - 42);
    let pending = (OWNER, 0u8, USER);
    for rows in [
        vec![pending, pending],
        vec![(OWNER, 3, USER)],
        vec![(OWNER, 0, OWNER)],
        vec![(OWNER, 1, USER)],
        vec![(OWNER, 2, USER), (USER, 1, AGENT)],
        vec![(OWNER, 1, USER), (USER, 1, OWNER)],
    ] {
        let mut bad = prefix.clone();
        put(&mut bad, rows);
        assert!(Ledgers::decode(ChainName::Testnet, &bad).is_err());
    }
    assert!(Ledgers::decode(ChainName::Testnet, &bytes[..bytes.len() - 1]).is_err());
}
