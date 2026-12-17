//! RE-010. Compare spot maker decisions, fee-call arguments and taker limits.
use exchange::{
    action_dispatch::accounts::AccountState,
    action_wire::user::orders::Builder,
    assets::{Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    fees::PRIVILEGED_OPEN_ORDER_ADDRESSES,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, OrderRecord},
    perp_match_fees::MatchFees,
    spot_book_entry::SpotBookOrder,
    trading::OrderError,
};
use std::io::{self, BufRead};

fn main() {
    let mut last = [1; 20];
    last[19] = 2;
    let users = [
        [1; 20],
        [2; 20],
        PRIVILEGED_OPEN_ORDER_ADDRESSES[0],
        PRIVILEGED_OPEN_ORDER_ADDRESSES[1],
        last,
    ];
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [side, price, asset, remaining, maker_lots, total, hold, reduce, who, other, decimals, missing, _tree, mode, maker_builder, taker_builder] =
            std::array::from_fn(|_| it.next().unwrap());
        assert!(it.next().is_none());
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 1,
                wei_decimals: 1,
            },
            SpotTokenMeta {
                sz_decimals: 1,
                wei_decimals: 1 + decimals as u8,
            },
        ];
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(0)
            };
            8
        ];
        let user = users[who as usize];
        let mut accounts = AccountState::default();
        if missing != 1 {
            let token = if missing == 2 { 1 - side } else { side };
            let b = accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token as usize)
                .or_default();
            b.total = total;
            b.hold = hold;
        }
        let side = Side::from_raw_byte(side as u8);
        let pending = SpotBookOrder {
            asset: SpotAsset(asset),
            priority: 0,
            market: false,
            order: InsertOrderRequest {
                oid: 999,
                user,
                side,
                limit_px: Px(price),
                sz: Sz(remaining.max(1)),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            },
        };
        let maker = OrderRecord {
            oid: 888,
            user: users[other as usize],
            side: side.opposite(),
            limit_px: Px(price),
            sz: Sz(maker_lots),
            orig_sz: Sz(maker_lots),
            reduce_only: reduce != 0,
            timestamp: 0,
            cloid: None,
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: Vec::new(),
        };
        let builder = Builder {
            builder: [8; 20],
            fee: 1,
            shares: vec![],
        };
        let fees = MatchFees {
            accounts: &accounts,
            mode: mode as u8,
            maker: (maker_builder != 0).then_some(&builder),
            taker: (taker_builder != 0).then_some(&builder),
        };
        let mut quotes = vec![];
        let output = ex
            .size_spot_match(&pending, &maker, remaining, fees, |q| {
                quotes.extend([
                    users.iter().position(|u| *u == q.user).unwrap() as u64,
                    q.asset.0,
                    q.amount,
                    q.builder.is_some() as u64,
                    q.mode as u64,
                    q.taker as u64,
                    q.side as u64,
                ]);
                Ok(())
            })
            .unwrap();
        let reason = match output.taker_error {
            None => (1u64 << 63) | 27,
            Some(OrderError::Market { external, reason }) => {
                assert_eq!(external, 10000 + asset as u32);
                reason
            }
            e => panic!("{e:?}"),
        };
        print!(
            "{} {} {} {}",
            output.maker as u8, reason, output.taker_lots, output.fill_lots
        );
        for field in quotes {
            print!(" {field}")
        }
        println!()
    }
}
