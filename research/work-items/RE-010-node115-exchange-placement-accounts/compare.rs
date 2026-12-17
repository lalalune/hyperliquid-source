//! Project the live account windows, operation and transfer trace on node #115.
use exchange::{
    action_dispatch::{
        account_preparation::{Book, Dex, Direction, Risk},
        account_windows::{Limits, Record},
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        selection::{Admission, DispatchError, HandlerContext},
        set_referrer::Moment,
    },
    assets::{PerpAsset, Side, SpotAsset, SpotPairMeta, Token},
    modify_window_admission::{PackedTime, Window},
    orchestrator::Exchange,
    placement::{Placement, PlacementRequest},
    trading::{OrderError, PreparedOrder, PreparedType},
    Address,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::{self, BufRead},
};

struct Snapshot {
    dexes: [Dex; 2],
    values: [i64; 2],
    capacity: Option<(i64, i64)>,
    calls: RefCell<Vec<String>>,
    transfers: usize,
    fail: usize,
}

impl Book for Snapshot {
    fn dexes(&self) -> &[Dex] {
        &self.dexes
    }
    fn capacity(&self, _: &AccountState, _: usize) -> Option<(i64, i64)> {
        self.capacity
    }
    fn risk(&self, _: &AccountState, _: Address, dex: usize) -> Result<Risk, DispatchError> {
        self.calls.borrow_mut().push(format!("r{dex}"));
        Ok(Risk {
            value: self.values[dex],
            ..Default::default()
        })
    }
    fn blp_tokens(&self) -> &BTreeMap<usize, u64> {
        static EMPTY: BTreeMap<usize, u64> = BTreeMap::new();
        &EMPTY
    }
    fn blp_balances(&self, _: Address, _: usize) -> Option<[u64; 2]> {
        unreachable!()
    }
    fn adjust_blp(&mut self, _: &mut AccountState, _: Address, _: usize, _: u8) {
        unreachable!()
    }
    fn transfer(
        &mut self,
        _: &mut Admission<'_>,
        _: Address,
        index: usize,
        direction: Direction,
        amount: u64,
    ) -> Result<(), DispatchError> {
        self.transfers += 1;
        let to_spot = u8::from(direction == Direction::ToSpot);
        self.calls
            .borrow_mut()
            .push(format!("t{index}.{to_spot}.{amount}"));
        if self.transfers == self.fail {
            Err(DispatchError::Rejected(0x156))
        } else {
            Ok(())
        }
    }
}

fn order<A>(asset: A, side: Side) -> PreparedOrder<A> {
    PreparedOrder {
        asset,
        lots: 7,
        price: 300,
        side,
        reduce_only: false,
        order_type: PreparedType::Limit(2),
        client_id: None,
    }
}

fn placed<A>() -> Placement<A> {
    Placement {
        oid: 77,
        client_id: None,
        fills: vec![],
        check_resting_priority: false,
    }
}

fn main() {
    let perp = std::env::args().nth(1).unwrap() == "perp";
    let user: Address = std::array::from_fn(|i| i as u8);
    for line in io::stdin().lock().lines() {
        let [mode,slot,quote,side,flags,after,error,depth,count,now,first,second,moves,free,cap,used,main,named,fail]:[i128;19]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let side = Side::from_raw_byte(side as u8);
        let mut ex = Exchange::new();
        ex.global_settings.dex_abstraction_enabled = flags & 4 != 0;
        ex.spot_meta.universe.push(SpotPairMeta {
            base: Token(1),
            quote: Token(quote as u64),
        });
        let mut snapshot = Snapshot {
            dexes: [
                Dex { index: 0, token: 0 },
                Dex {
                    index: 1,
                    token: quote as usize,
                },
            ],
            values: [main as i64, named as i64],
            capacity: (cap >= 0).then_some((cap as i64, used as i64)),
            transfers: 0,
            fail: fail as usize,
            calls: Default::default(),
        };
        let ctx = HandlerContext {
            transfer_classes: [(user, mode as u8)].into(),
            flag_7b8: flags & 1 != 0,
            flag_7b9: flags & 2 != 0,
            account_limits: Some(Limits {
                periods_ms: [1000, 60000],
                maxima: [first as u64, second as u64],
            }),
            now: Moment::new(719163, now as u32, 0),
            ..Default::default()
        };
        let mut state = AccountState::default();
        state.outcomes.split_count = depth as u64;
        state.windows.moves = moves as u64;
        state.windows.accepted = count as u64;
        state.windows.users.insert(
            user,
            Record {
                windows: [Window {
                    count: count as u64,
                    time: PackedTime {
                        year_ordinal_flags: 0xf6401a,
                        seconds: 25,
                        nanos: 0,
                    },
                }; 2],
                moves: moves as u64,
                accepted: count as u64,
            },
        );
        for token in 0..2 {
            let row = state
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token)
                .or_default();
            row.total = free as u64 + 5;
            row.hold = 5;
        }
        let mut gate = Admission {
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            overrides: Overrides::Tree(&Default::default()),
            selector: &Default::default(),
            restricted: &Default::default(),
            state: &mut Default::default(),
            accounts: &mut state,
        };
        let operation = |ex: &mut Exchange, gate: &mut Admission<'_>, b: &mut Snapshot| {
            b.calls
                .borrow_mut()
                .push(format!("x{}", gate.accounts.outcomes.split_count));
            ex.global_settings.dex_abstraction_enabled = after != 0;
        };
        let reply = if perp {
            let item = order(PerpAsset(slot as u64 * 10000), side);
            let r = PlacementRequest {
                user,
                index: 0,
                order: &item,
                builder: None,
                bid: 0,
            };
            ex.place_in_account(&r, &mut gate, &ctx, &mut snapshot, |ex, g, b, _| {
                operation(ex, g, b);
                if error == 0 {
                    Ok(placed())
                } else {
                    Err((1_u64 << 63) | 9)
                }
            })
            .map(|v| v.oid)
        } else {
            let item = order(SpotAsset(0), side);
            let r = PlacementRequest {
                user,
                index: 0,
                order: &item,
                builder: None,
                bid: 0,
            };
            ex.place_in_account(&r, &mut gate, &ctx, &mut snapshot, |ex, g, b, _| {
                operation(ex, g, b);
                if error == 0 {
                    Ok(placed())
                } else {
                    Err(OrderError::AssetOutOfRange(PerpAsset(11)))
                }
            })
            .map(|v| v.oid)
        };
        match reply {
            Ok(id) => print!("418 {id}"),
            Err(OrderError::Market { external, reason }) => print!("200 {external}.{reason}"),
            Err(OrderError::AssetOutOfRange(v)) => print!("100 {}", v.0),
            Err(e) => print!("{} 0", e.status().unwrap()),
        }
        print!(
            " {} {} {}",
            state.outcomes.split_count, state.windows.accepted, state.windows.moves
        );
        let row = state.windows.users[&user];
        for w in row.windows {
            assert_eq!(w.time.nanos, 0);
            print!(
                " {} {}",
                w.count,
                (u64::from(w.time.seconds) << 32) | u64::from(w.time.year_ordinal_flags)
            );
        }
        print!(" {} {}", row.accepted, row.moves);
        for field in snapshot.calls.into_inner() {
            print!(" {field}");
        }
        println!();
    }
}
