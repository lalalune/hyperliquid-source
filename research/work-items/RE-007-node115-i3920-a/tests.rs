use super::*;
use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    schema::{Hip3Limits, Hip3Schema, Hip3State},
};
use Failure::*;

fn row(used: u64) -> DexMetadata {
    let stamp = Timestamp {
        date: Date::new(2026, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 1,
            oi_sz_cap_per_perp: 1,
            max_transfer_ntl2: 1,
            max_under_initial_margin_transfer_ntl2: 1,
            daily_px_range: 1.try_into().unwrap(),
            max_n_users_with_positions: 1,
        },
        schema: Box::new(Hip3Schema {
            name: "xyz".into(),
            full_name: "Example".into(),
            deployer: [9; 20],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
            sub_deployers: Default::default(),
        }),
        state: Hip3State {
            last_settlement_time: stamp,
            deploy_time: stamp,
            n_reserve_deployments_used: used,
            disabled_state: DisabledState::Na,
            m: false,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}
const REQUEST: AssetRegistration = AssetRegistration {
    route: AssetRegistrationRoute::Existing(Pdi(1)),
    caller: [8; 20],
    deployer: [9; 20],
};
fn slot() -> Auction {
    Auction {
        context: RegistrationContext {
            tag: 0,
            price: 77,
            token: 42,
        },
        width_ms: 1000,
        index: 1,
        opening: 1000,
        floor: 100,
    }
}
#[test]
fn shared_quotes() {
    let mut counts = [0; 3];
    let metadata = row(0);
    for line in include_str!("../RE-010-node115-gossip-priority-handler/cases.tsv").lines() {
        let f: Vec<_> = line.split('\t').collect();
        if f[0] != "3139322e302e322e33" || f[5] != "0" || f[11].starts_with('-') {
            continue;
        }
        let n = |i: usize| f[i].parse::<u64>().unwrap();
        let expected = match f[16] {
            "0" | "398" | "399" => {
                counts[0] += 1;
                Ok(if f[16] == "0" { n(19) } else { n(17) })
            }
            "397" => {
                counts[1] += 1;
                Err(BeforeStart)
            }
            "196" => {
                counts[2] += 1;
                Err(InvertedPrices)
            }
            _ => continue,
        };
        let auction = Auction {
            width_ms: n(6),
            index: n(7),
            opening: n(8),
            floor: n(9),
            ..slot()
        };
        for cap in [None, Some(0)] {
            let observed = admit(
                &REQUEST,
                &metadata,
                3,
                cap,
                &auction,
                (n(11), n(12) as u32),
                |payer, token| {
                    assert_eq!((payer, token), ([8; 20], 42));
                    Some((u64::MAX, 0))
                },
            );
            assert_eq!(
                observed,
                expected
                    .as_ref()
                    .map(|&price| Some(Charge {
                        price,
                        token: 42,
                        reserve: cap.is_some()
                    }))
                    .map_err(|e| match e {
                        BeforeStart => BeforeStart,
                        InvertedPrices => InvertedPrices,
                        _ => unreachable!(),
                    }),
                "{line}"
            );
        }
    }
    println!("quote / before / inverted {counts:?} x ordinary and reserve");
    assert!(counts[0] > 500 && counts[1] > 0 && counts[2] > 50);
}
#[test]
fn precedence() {
    let mut auction = slot();
    let now = (1, 500_000_000);
    let check = |a: &Auction, cap, assets, used, entry, read, want| {
        let mut looked = false;
        let got = admit(&REQUEST, &row(used), assets, cap, a, now, |payer, token| {
            assert_eq!((payer, token), ([8; 20], 42));
            looked = true;
            entry
        });
        println!(
            "tag={} cap={cap:?} n={assets} used={used} balance={entry:?} read={looked} {got:?}",
            a.context.tag
        );
        assert_eq!((looked, got), (read, want));
    };
    let charge = |price, reserve| {
        Ok(Some(Charge {
            price,
            token: 42,
            reserve,
        }))
    };
    let exact = Some((750, 200));
    check(
        &auction,
        Some(549),
        3,
        0,
        None,
        false,
        Err(AboveCap { token: 42 }),
    );
    check(&auction, Some(550), 3, 0, exact, true, charge(550, false));
    check(
        &auction,
        Some(551),
        3,
        0,
        Some((749, 200)),
        true,
        Err(Insufficient { token: 42 }),
    );
    check(
        &auction,
        None,
        3,
        0,
        Some((u64::MAX, u64::MAX)),
        true,
        Err(Insufficient { token: 42 }),
    );
    check(&auction, Some(0), 3, 6, exact, true, charge(550, true));
    auction.index = u64::MAX;
    check(&auction, None, 3, 0, None, false, Err(InvalidClock));
    check(&auction, None, 2, 0, None, false, Ok(None));
    auction.context.tag = 1;
    check(&auction, Some(0), 3, 0, exact, true, charge(77, true));
    check(
        &auction,
        None,
        3,
        0,
        None,
        false,
        Err(Registry(RegistryError::RegistrationPriceClosed)),
    );
    auction.context.tag = 2;
    check(
        &auction,
        Some(0),
        3,
        7,
        None,
        false,
        Err(Registry(RegistryError::NoReserveDeploymentsRemaining)),
    );
    check(
        &auction,
        None,
        2,
        0,
        None,
        false,
        Err(Registry(RegistryError::RegistrationContextAbsent)),
    );
}
