// The replay prepends setup(), row() and imports from tests/funding.rs.
fn main() {
    use exchange::{
        assets::PerpAsset,
        clearinghouse::leverage_aggregate::{Fault, Row, User},
        clock::ExchangeTime,
        funding_settlement::{DistributionFault, FundingAccount},
        funding_settlement_user::Position,
        margin_acceptance::PositionTerms,
    };
    let key = [1; 20];
    for seed in 0..4 {
        for stop in 0..=2 {
            let (mut ex, mut bucket) = setup();
            for i in 0..2 {
                let ch = &mut ex.dex_registry.get_mut(Pdi(i)).unwrap().clearinghouse;
                ch.oracle_prices = vec![1_000_000];
                ch.funding_samples = BTreeMap::from([(0, vec![0.0002, 0.0004])]);
                for (id, size, margin_mode) in [(1, 3, 0), (2, -2, 1)] {
                    let position = Position {
                        size,
                        margin_mode,
                        isolated_balance: 100,
                        funding_accumulators: [0; 3],
                    };
                    ch.funding.accounts.insert(
                        [id; 20],
                        FundingAccount {
                            cross_balance: 100,
                            positions: BTreeMap::from([(0, position)]),
                        },
                    );
                    if seed & 1 == 0 {
                        ch.funding.zero_leverage.insert(([id; 20], 0));
                    } else {
                        ch.margin.terms.insert(
                            ([id; 20], PerpAsset(0)),
                            PositionTerms {
                                leverage: 0,
                                table_id: 0,
                            },
                        );
                    }
                }
                let index = if seed & 2 == 0 {
                    &mut ch.funding.leverage_users
                } else {
                    &mut ch.margin.leverage_index
                };
                index.insert(
                    key,
                    User {
                        aggregate: 1000,
                        assets: [(
                            0,
                            Row {
                                price: 1,
                                side_values: [1234; 2],
                                side_quantities: [0; 2],
                                size: 1,
                                leverage: if i == stop { 7 } else { 0 },
                            },
                        )]
                        .into(),
                    },
                );
            }
            let empty = BTreeMap::new();
            let excluded = BTreeSet::new();
            let rows = [row(0, 1, &empty, &excluded), row(7, 0, &empty, &excluded)];
            let stamp = ExchangeTime::from_words([0xfd0016, 59, 501]).unwrap();
            let outcome = match ex.begin_block_and_settle(21, stamp, &mut bucket, &rows) {
                Ok(Some((_, r))) if r.len() == 2 => 2,
                Err(FundingStop::Settlement {
                    row: Pdi(i),
                    cause:
                        DistributionFault::Leverage {
                            user,
                            asset: 0,
                            cause: Fault::NewLeverageZero,
                        },
                }) if user == key => i,
                e => panic!("{e:?}"),
            };
            let houses = [0, 1].map(|i| &ex.dex_registry.get(Pdi(i)).unwrap().clearinghouse);
            print!("{outcome}");
            for ch in houses {
                print!(" {}", ch.funding_samples[&0].len());
            }
            for ch in houses {
                let u = if seed & 2 == 0 {
                    &ch.funding.leverage_users[&key]
                } else {
                    &ch.margin.leverage_index[&key]
                };
                print!(
                    " {} {} {} {}",
                    ch.funding.accounts[&key].cross_balance,
                    ch.funding.accounts[&[2; 20]].positions[&0].isolated_balance,
                    u.assets[&0].leverage,
                    u.aggregate
                );
            }
            println!();
        }
    }
}
