//! Compare with the selected ring and address table values from #115.
use exchange::{
    action_dispatch::{
        accounts::AccountState,
        aliases::{hash_address, AliasRow, AliasTable},
    },
    assets::{SpotTokenMeta, Token},
    builder_fees::OrderAccounts,
    orchestrator::Exchange,
    priority_debit::PriorityTotals,
    Address,
};
use std::io::{self, BufRead};

fn main() {
    let user: Address = std::array::from_fn(|i| i as u8);
    let mut parent = user;
    parent[19] = 255;
    for line in io::stdin().lock().lines() {
        let [spot, alias, amount, balance, pending, collected, paid, quote, net, perp, owner_net, hype, price, scale, _layout, stats]:[i128;16]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let owner = if matches!(alias, 1 | 2) { parent } else { user };
        let mut entries = Vec::new();
        if alias != 0 {
            entries.push(if alias == 3 { parent } else { user });
        }
        if alias == 2 {
            entries.push([0; 20]);
        }
        let mut controls = [255; 32];
        let mut buckets = [usize::MAX; 16];
        let mut rows = Vec::new();
        for (i, k) in entries.iter().enumerate() {
            let hash = hash_address(3, 5, k);
            let mut slot = hash as usize & 15;
            while controls[slot] != 255 {
                slot = (slot + 1) & 15;
            }
            buckets[slot] = i;
            controls[slot] = (hash >> 57) as u8;
            controls[slot + 16] = controls[slot];
            rows.push(AliasRow {
                hash,
                key: *k,
                target: if i == 0 { owner } else { [0; 20] },
            });
        }
        let aliases = AliasTable {
            rows: &rows,
            controls: &controls,
            buckets: &buckets,
            seeds: [3, 5],
        };
        let accounts = OrderAccounts {
            aliases: &aliases,
            perp_users: &[],
            spot_users: &Default::default(),
        };
        let mut ex = Exchange::new();
        let mut state = AccountState::default();
        ex.end_state.special_token = u64::try_from(hype).ok();
        let token = hype.max(0) as usize;
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 2 + scale as u8
            };
            2
        ];
        if price >= 0 {
            ex.token_prices.insert(Token(token as u64), price as u64);
        }
        if balance >= 0 {
            state.staking.user_balances.insert(owner, balance as u64);
        }
        state
            .staking
            .pending_withdrawals
            .insert(owner, pending as u64);
        if collected >= 0 {
            state
                .rewards
                .spot
                .token_fees_collected
                .insert(token, collected as u64);
        }
        if stats & 1 != 0 {
            ex.priority_totals.insert(
                user,
                PriorityTotals {
                    paid: paid as u64,
                    quote: quote as u64,
                    alias_net: net as i64,
                    perp: perp as i64,
                },
            );
        }
        if stats & 2 != 0 {
            ex.priority_totals.insert(
                parent,
                PriorityTotals {
                    paid: 12,
                    quote: 13,
                    alias_net: owner_net as i64,
                    perp: 14,
                },
            );
        }
        ex.debit_priority(user, amount as u64, spot != 0, &accounts, &mut state)
            .unwrap();
        assert_eq!(state.staking.pending_withdrawals[&owner], pending as u64);
        assert!(
            state.staking.user_balances.len() <= 1
                && state.rewards.spot.token_fees_collected.len() <= 1
        );
        let word = |v: Option<&u64>| v.copied().map(i128::from).unwrap_or(-1);
        print!(
            "{} {}",
            word(state.staking.user_balances.get(&owner)),
            word(state.rewards.spot.token_fees_collected.get(&token))
        );
        for address in [user, parent] {
            if let Some(t) = ex.priority_totals.get(&address) {
                print!(" {} {} {} {}", t.paid, t.quote, t.alias_net, t.perp);
            } else {
                print!(" -");
            }
        }
        println!();
    }
}
