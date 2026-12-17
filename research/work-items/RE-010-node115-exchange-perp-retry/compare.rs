//! Compare the maker retry decision and account trace on node #115.
use exchange::{
    action_dispatch::{
        account_preparation::{Book, Dex, Direction, Risk},
        account_windows::{Limits, Record},
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        selection::{Admission, DispatchError, HandlerContext},
        set_referrer::Moment,
    },
    assets::PerpAsset,
    modify_window_admission::{PackedTime, Window},
    orchestrator::Exchange,
    perp_fill_margin::PerpMatch,
    perp_match_size::MakerStatus,
    perp_retry::PerpMakerAccounts,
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

fn main() {
    let user: Address = std::array::from_fn(|i| i as u8);
    for line in io::stdin().lock().lines() {
        let [mode,slot,quote,_,flags,_,_,depth,count,now,first,second,moves,free,cap,used,main,named,fail,initial,retried,lookup,remaining]:[i128;23]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = Exchange::new();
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
        let mut ctx = HandlerContext {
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
        if lookup != 1 {
            ctx.transfer_classes.clear();
            if lookup == 2 {
                let mut other = user;
                other[19] = 254;
                ctx.transfer_classes.insert(other, mode as u8);
            }
        }
        let status = |k: i128| {
            [
                MakerStatus::Capacity,
                MakerStatus::ReduceOnly,
                MakerStatus::SelfTrade,
                MakerStatus::Unchanged,
            ][k as usize]
        };
        let mut attempts = 0;
        let mut accounts = PerpMakerAccounts {
            admission: &mut gate,
            handler: &ctx,
            book: &mut snapshot,
        };
        let result = ex
            .decide_perp_match(
                PerpAsset(slot as u64 * 10000 + 7),
                user,
                &mut accounts,
                |_, a| {
                    attempts += 1;
                    assert_eq!(a.outcomes.split_count, depth as u64);
                    Ok(PerpMatch {
                        maker: status(if attempts == 1 { initial } else { retried }),
                        taker_lots: (remaining as u64).wrapping_add(attempts),
                        taker_error: None,
                        fill: None,
                    })
                },
            )
            .unwrap();
        assert_eq!(result.taker_lots, (remaining as u64).wrapping_add(attempts));
        assert_eq!(gate.accounts.windows.users[&user].accepted, count as u64);
        let trace = snapshot.calls.into_inner();
        let mut result = vec![
            (result.maker as u8).to_string(),
            attempts.to_string(),
            gate.accounts.windows.moves.to_string(),
            gate.accounts.windows.users[&user].moves.to_string(),
            gate.accounts.windows.users[&user].accepted.to_string(),
            "m1".into(),
        ];
        result.extend(trace);
        if attempts == 2 {
            result.push("m2".into());
        }
        println!("{}", result.join(" "));
    }
}
