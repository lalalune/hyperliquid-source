//! RE-010. Paired pre-trade balances and live spot notionals on Linux #115.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    placement::PlacementFill,
    spot_fill::{SpotFill, SpotFillParticipant},
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut values = line.split_whitespace();
        let has_price = values.clone().nth(7).unwrap() != "-1";
        let [side,price,lots,base,quote,bd,qd,rate,start,cash,basis,cost,mask,_tree,notional,asset,_missing]:[u64;17]=std::array::from_fn(|_|match values.next().unwrap(){"-1"=>0,s=>s.parse().unwrap()});
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = [(8, 8), (2, 2 + bd as u8), (2, 2 + qd as u8)]
            .map(|(sz_decimals, wei_decimals)| SpotTokenMeta {
                sz_decimals,
                wei_decimals,
            })
            .into();
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(base),
                quote: Token(quote)
            };
            4
        ];
        if has_price {
            ex.token_prices.insert(Token(quote), rate);
        }
        let mut accounts = AccountState::default();
        let user = [1 + side as u8; 20];
        for (j, t) in [base, quote].into_iter().enumerate() {
            if mask & (1 << j) != 0 {
                let cell = accounts
                    .rewards
                    .spot
                    .user_states
                    .entry(user)
                    .or_default()
                    .entry(t as usize)
                    .or_default();
                cell.total = 700 + j as u64;
                cell.hold = 100 + j as u64;
                cell.entry_ntl = [basis, cost][j];
            }
        }
        let fill = SpotFill {
            placement: PlacementFill {
                asset: SpotAsset(asset),
                lots,
                notional,
                priority: [None; 2],
                second_side: false,
            },
            price,
            time: ExchangeTime::from_words([0xf6401a, 25, 123456789]).unwrap(),
            sides: std::array::from_fn(|i| SpotFillParticipant {
                user: [1 + i as u8; 20],
                oid: 0,
                client_id: None,
                builder: None,
                before: if side == i as u64 {
                    [start, cash]
                } else {
                    [91, 93]
                },
            }),
            settlement: None,
        };
        let prior = ex
            .update_spot_cost_basis(&mut accounts, &fill, Side::from_raw_byte(side as u8))
            .unwrap();
        let states = accounts.rewards.spot.user_states.get(&user);
        let cells = [base, quote].map(|t| states.and_then(|row| row.get(&(t as usize))));
        print!(
            "{} 1 {prior}",
            cells[0].is_some() as u8 + 2 * cells[1].is_some() as u8
        );
        for cell in cells {
            if let Some(c) = cell {
                print!(" {} {} {}", c.total, c.hold, c.entry_ntl);
            } else {
                print!(" 0 0 0");
            }
        }
        println!();
    }
}
