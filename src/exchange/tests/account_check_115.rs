//! The check of one account, `0x2c38bc0`, interpreted from node #115's bytes, against `account_check`.
//! The lines come from `research/work-items/RE-007-node115-i3916-account-check`: inputs | what the target did.

use std::collections::BTreeMap;

use dex_registry::registry::Pdi;
use exchange::account_check::{account_check, CheckHost};
use exchange::action_dispatch::accounts::AccountState;
use exchange::backstop_withdrawal::AccountValue;
use exchange::dex_risk::Site;
use exchange::liquidation_step::LiquidationCounts;
use exchange::market_liquidation::AccountCheck;
use exchange::orchestrator::Exchange;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-007-node115-i3916-account-check/vectors.txt");

struct Host {
    log: Vec<&'static str>,
    lend: bool,
    perps: Vec<Option<Vec<u64>>>,
    values: Vec<Result<AccountValue, u8>>,
}

impl Host {
    /// How often the callee was called before.
    fn called(&mut self, name: &'static str) -> usize {
        self.log.push(name);
        self.log.iter().filter(|&&n| n == name).count() - 1
    }
}

impl CheckHost for Host {
    fn perps_at_risk(
        &mut self,
        _: &mut Site<'_>,
        _: &[u8; 20],
        with_borrow_lend: bool,
    ) -> Option<Vec<u64>> {
        assert_eq!(with_borrow_lend, self.lend);
        let nth = self.called("perps");
        self.perps[nth].clone()
    }

    fn cancel_orders(&mut self, _: &mut Site<'_>, _: &[u8; 20]) {
        self.called("cancel");
    }

    fn borrow_lend_value(&mut self, _: &mut Site<'_>, _: &[u8; 20]) -> Result<AccountValue, u8> {
        let nth = self.called("value");
        self.values[nth]
    }
}

fn tokens(word: &str) -> Option<Vec<u64>> {
    let (_, list) = word.split_once(':')?;
    Some(
        list.split(',')
            .filter(|t| !t.is_empty())
            .map(|t| t.parse().unwrap())
            .collect(),
    )
}

fn value(word: &str) -> Result<AccountValue, u8> {
    if let Some(status) = word.strip_prefix("status:") {
        return Err(status.parse().unwrap());
    }
    let words: Vec<u64> = word.split(':').map(|w| w.parse().unwrap()).collect();
    Ok(AccountValue {
        borrowed: words[0],
        weighted: [words[1], words[2], words[3]],
        ..AccountValue::default()
    })
}

fn run(input: &str) -> String {
    let words: Vec<&str> = input.split(' ').collect();
    let byte = |i: usize| u8::from_str_radix(&words[0][2 * i..2 * i + 2], 16).unwrap();
    let user: [u8; 20] = std::array::from_fn(byte);
    let lend = words[1] == "1";
    let counts: [u64; 2] = [words[6].parse().unwrap(), words[7].parse().unwrap()];
    let mut exchange = Exchange::new();
    let started = |[checks, cancellations]: [u64; 2]| LiquidationCounts {
        checks,
        cancellations,
        ..LiquidationCounts::default()
    };
    exchange.risk.liquidations = started(counts);
    exchange.risk.liquidations_by_account =
        BTreeMap::from([(user, started([counts[1], counts[0]]))]);
    let mut accounts = AccountState::default();
    let mut host = Host {
        log: Vec::new(),
        lend,
        perps: vec![tokens(words[2]), tokens(words[3])],
        values: vec![value(words[4]), value(words[5])],
    };
    let mut at = Site {
        exchange: &mut exchange,
        accounts: &mut accounts,
        dex: Pdi::MAIN,
        now: 0,
    };
    let found = account_check(&mut at, &mut host, &user, lend);
    let (all, own) = (
        exchange.risk.liquidations,
        exchange.risk.liquidations_by_account[&user],
    );
    let mut out = format!(
        "{} {} {} {}",
        all.checks, all.cancellations, own.checks, own.cancellations
    );
    for call in host.log {
        out = out + " " + call;
    }
    match found {
        AccountCheck::Healthy => out + " healthy",
        AccountCheck::Recovered => out + " recovered",
        AccountCheck::AtRisk { tokens, refused } => {
            let list = tokens.map_or("none".to_string(), |tokens| {
                let words: Vec<String> = tokens.iter().map(u64::to_string).collect();
                format!("{}:{}", words.len(), words.join(","))
            });
            format!("{out} risk {list} {}", u8::from(refused))
        }
    }
}

#[test]
fn every_interpreted_check_is_reproduced() {
    let mut differ = Vec::new();
    for line in VECTORS.lines() {
        let (input, wanted) = line.split_once('|').unwrap();
        // The last byte of an account at risk says how its debt is to be planned. No caller in the risk step reads it.
        let wanted = match wanted.contains(" risk ") {
            true => wanted.rsplit_once(' ').unwrap().0,
            false => wanted,
        };
        let got = run(input);
        if got != wanted {
            differ.push(format!("{input}\n  target {wanted}\n  rust   {got}"));
        }
    }
    let count = VECTORS.lines().count();
    assert_eq!(count, 1173);
    assert!(
        differ.is_empty(),
        "{} of {count} differ:\n{}",
        differ.len(),
        differ[..differ.len().min(5)].join("\n")
    );
}
