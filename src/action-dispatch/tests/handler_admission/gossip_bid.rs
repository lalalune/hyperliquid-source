use super::*;
use action_dispatch::{accounts::AccountState, gossip_bid::Slot, set_referrer::Moment};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use std::net::Ipv4Addr;

fn accounts() -> AccountState {
    let mut accounts = AccountState::default();
    accounts.rewards.spot.tokens = ["USDC", "HYPE"]
        .into_iter()
        .map(|name| SpotTokenSpec {
            name: name.into(),
            sz_decimals: 1,
            wei_decimals: 3,
        })
        .collect();
    accounts
}

fn submit(
    accounts: &mut AccountState,
    now: Option<Moment>,
    raw: &[u8],
    ip: &[u8],
) -> Result<HandlerResult<()>, DispatchError> {
    Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts,
    }
    .handle(
        ActionView {
            strings: &[(0x18, ip)],
            ..ActionView::inline(raw)
        },
        USER,
        &HandlerContext {
            now,
            ..Default::default()
        },
        unexpected,
        |_| panic!("bid must finish in the handler"),
    )
}

#[test]
fn gossip_bid_matches_interpreted_auction_and_payment() {
    let cases = include_str!(
        "../../../../research/work-items/RE-010-node115-gossip-priority-handler/cases.tsv"
    );
    for case in cases.lines() {
        let f: Vec<_> = case.split('\t').collect();
        let v = |i: usize| f[i].parse::<u64>().unwrap();
        let ip: Vec<u8> = (0..f[0].len())
            .step_by(2)
            .map(|i| hex(&f[0][i..i + 2]) as u8)
            .collect();
        let mut raw = bytes(80);
        put(&mut raw, 0x30, v(1));
        put(&mut raw, 8, v(2));
        put(&mut raw, 16, v(3));
        put(&mut raw, 0x28, ip.len() as u64);
        let token = v(10) as usize;
        let mut accounts = accounts();
        let slot = Slot {
            paid: (v(5) != 0).then_some(29),
            bucket_millis: v(6),
            bucket_id: v(7),
            start_price: v(8),
            floor: v(9),
            token,
            ip: None,
        };
        accounts.gossip_slots = f[4]
            .parse::<usize>()
            .ok()
            .map(|len| vec![slot.clone(); len]);
        let secs = f[11].parse::<i64>().unwrap();
        let now = Moment::new(
            719_163 + secs.div_euclid(86400) as i32,
            secs.rem_euclid(86400) as u32,
            v(12) as u32,
        );
        let spot = &mut accounts.rewards.spot;
        spot.user_states.entry(USER).or_default().insert(
            token,
            SpotBalance {
                total: v(13),
                hold: v(14),
                entry_ntl: 171,
            },
        );
        spot.token_fees_collected.insert(token, v(15));
        let expected = match f[16].parse::<i32>().unwrap() {
            -1 => Err(InvalidAuctionTime),
            -2 => Err(Rejected(0x18f)),
            0 => Ok(HandlerResult::Success),
            0x154 => Err(Overflow(v(17))),
            0x18e => Err(GasAboveMaximum {
                price: v(17),
                token,
            }),
            0x18f => Err(InsufficientGas {
                price: v(17),
                token,
            }),
            n => Err(Rejected(n as u16)),
        };
        assert_eq!(submit(&mut accounts, now, &raw, &ip), expected, "{case}");
        for (i, after) in accounts.gossip_slots.iter().flatten().enumerate() {
            let mut want = slot.clone();
            if i == v(1) as usize {
                want.paid = (v(18) != 0).then_some(v(19));
                want.ip = (v(20) != 0).then(|| Ipv4Addr::from((v(21) as u32).to_le_bytes()));
            }
            assert_eq!(after, &want, "{case}");
        }
        let spot = &accounts.rewards.spot;
        assert_eq!(spot.user_states.len(), 1);
        let b = &spot.user_states[&USER][&token];
        assert_eq!(
            (
                b.total,
                b.hold,
                b.entry_ntl,
                spot.token_fees_collected[&token]
            ),
            (v(22), v(23), 171, v(24)),
            "{case}"
        );
    }
    assert_eq!(cases.lines().count(), 1366);
}

#[test]
fn gossip_bid_validates_referents_and_records_a_free_win_once() {
    let mut accounts = accounts();
    accounts.gossip_slots = Some(vec![Slot::default()]);
    let mut raw = bytes(80);
    let now = Moment::new(719_163, 0, 0);
    let ip = b"203.0.113.1";
    put(&mut raw, 0x28, 16);
    assert_eq!(submit(&mut accounts, now, &raw[..55], ip), Err(Truncated));
    assert_eq!(submit(&mut accounts, now, &raw, &[]), Err(Rejected(0x158)));
    put(&mut raw, 0x28, ip.len() as u64);
    assert_eq!(
        submit(&mut accounts, now, &raw, &[]),
        Err(InvalidReference(0x18))
    );
    assert_eq!(submit(&mut accounts, None, &raw, ip), Err(MissingTime));
    assert!(accounts.rewards.spot.user_states.is_empty());
    assert!(accounts.rewards.spot.token_fees_collected.is_empty());
    assert_eq!(
        submit(&mut accounts, now, &raw, ip),
        Ok(HandlerResult::Success)
    );
    assert_eq!(
        submit(&mut accounts, None, &raw, b"203.0.113.2"),
        Err(Rejected(0x18c))
    );
    let slot = &accounts.gossip_slots.unwrap()[0];
    assert_eq!(slot.paid, Some(0));
    assert_eq!(slot.ip, Some(Ipv4Addr::new(203, 0, 113, 1)));
    let spot = &accounts.rewards.spot;
    assert_eq!(spot.user_states[&USER][&0].total, 0);
    assert_eq!(spot.token_fees_collected[&0], 0);
}
