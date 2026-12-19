//! RegisterAsset: the fee transfer `0x2a80930` (FDE to `0x2a80bb5`), called
//! by the handler `0x2c46270` at `0x2c47148` after the commit, with the price
//! and token the fee helper `0x2c4e2c0` chose. Evidence:
//! `research/work-items/RE-007-i3920-register-asset-transfer` (48 runs of the
//! #115 bytes, replayed by the test below).

use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use dex_registry::registry::RegistrationContext;

type Address = [u8; 20];

/// The transfer's status when the hold reservation `0x3bf4b00` fails
/// (`0x2a80989`). Success is `0x1a2` (`0x2a80b17`).
pub const TAG_REGISTRATION_UNPAID: u16 = 0x18f;

/// The fee helper's block passed in RCX: price `+0x00`, token `+0x08`,
/// reserve byte `+0x10`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationCharge {
    pub price: u64,
    pub token: usize,
    pub reserve: bool,
}

/// The ledger event the transfer builds with `0x2bdd230` (tag
/// `0x8000000000000013`) and hands to `0x3fbb2a0`, which in #115 only drops
/// it. `fees_saturated` is set when the `token_fees_collected` add saturated
/// (the alert call `0x2a80b41`).
#[derive(Clone, Debug, PartialEq)]
pub struct RegistrationFeeEvent {
    pub users: Vec<Address>,
    pub token_name: String,
    pub amount: f64,
    pub fees_saturated: bool,
}

/// `0x2a80930`:
///
/// 1. `0x3bf4b00`: a token at or past the token count fails; a zero price
///    passes without a lookup; a payer without a spot row fails; otherwise
///    the token entry is created if missing (it stays when the check then
///    fails) and the price goes on hold when `hold + price` neither wraps nor
///    exceeds `total`, else the call fails. Failure: `0x18f`, nothing else.
/// 2. A context, when given, gets tag 1 and the price for a request whose
///    reserve byte is 0 (`0x2a80995..0x2a809ab`).
/// 3. `0x3bfa910` with the debit flag and no price: the row and entry are
///    created if missing, `total` and `hold` lose the price, `entry_ntl` stays.
/// 4. `token_fees_collected[token]` gains the price, saturating.
/// 5. The event names the payer, the token (`0x421b2e0`: token 0 is always
///    "USDC", others the token row's name) and the price divided by
///    `10^wei_decimals` in binary64.
///
/// Not modelled: the alias lookup `0x3c087b0` on spot meta `+0x48`, which
/// was only run on an empty map (a hit formats the name instead).
pub fn pay_registration_fee(
    spot: &mut SpotClearinghouse,
    payer: Address,
    charge: RegistrationCharge,
    context: Option<&mut RegistrationContext>,
) -> Result<RegistrationFeeEvent, u16> {
    let RegistrationCharge { price, token, reserve } = charge;
    if token >= spot.tokens.len() {
        return Err(TAG_REGISTRATION_UNPAID);
    }
    if price != 0 {
        let Some(row) = spot.user_states.get_mut(&payer) else {
            return Err(TAG_REGISTRATION_UNPAID);
        };
        let balance = row.entry(token).or_default();
        match balance.hold.checked_add(price).filter(|&hold| hold <= balance.total) {
            Some(hold) => balance.hold = hold,
            None => return Err(TAG_REGISTRATION_UNPAID),
        }
    }
    if let (Some(context), false) = (context, reserve) {
        context.tag = 1;
        context.price = price;
    }
    spot.user_states
        .entry(payer)
        .or_default()
        .entry(token)
        .or_default()
        .apply_delta(token, true, price, false, |_| None)
        .expect("the hold covers the debit");
    let fees = spot.token_fees_collected.entry(token).or_default();
    let fees_saturated = fees.checked_add(price).is_none();
    *fees = fees.saturating_add(price);
    let spec = &spot.tokens[token];
    let token_name = if token == 0 { "USDC".to_owned() } else { spec.name.clone() };
    let amount = price as f64 / 10f64.powi(i32::from(spec.wei_decimals));
    Ok(RegistrationFeeEvent { users: vec![payer], token_name, amount, fees_saturated })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};

    use super::*;

    const ORACLE: &str =
        include_str!("../../../research/work-items/RE-007-i3920-register-asset-transfer/oracle.tsv");

    fn address(name: &str) -> Address {
        let byte = match name {
            "D" => 0x5d,
            "O" => 0x0e,
            "P" => 0xa7,
            "Q" => 0x33,
            "R" => 0x01,
            "S" => 0x02,
            "T" => 0xfe,
            "U" => 0x80,
            "V" => 0x7f,
            _ => panic!("address {name}"),
        };
        [byte; 20]
    }

    type Rows = BTreeMap<Address, BTreeMap<usize, SpotBalance>>;

    /// `D:deque:0/1000/100/0,2/50/0/7;O:...` (the form is not state).
    fn users(text: &str) -> Rows {
        let mut out = Rows::new();
        for user in text.split(';').filter(|_| text != "-") {
            let mut parts = user.splitn(3, ':');
            let who = address(parts.next().unwrap());
            let _form = parts.next().unwrap();
            let row = out.entry(who).or_default();
            for e in parts.next().unwrap().split(',').filter(|e| !e.is_empty()) {
                let w: Vec<u64> = e.split('/').map(|x| x.parse().unwrap()).collect();
                row.insert(w[0] as usize, SpotBalance { total: w[1], hold: w[2], entry_ntl: w[3] });
            }
        }
        out
    }

    fn fees(text: &str) -> BTreeMap<usize, u64> {
        let (_form, rows) = text.split_once(':').unwrap();
        rows.split(',')
            .filter(|e| !e.is_empty())
            .map(|e| e.split_once('/').unwrap())
            .map(|(t, v)| (t.parse().unwrap(), v.parse().unwrap()))
            .collect()
    }

    fn tokens(header: &str) -> Vec<SpotTokenSpec> {
        header
            .trim_start_matches("# tokens (name, sz, wei): ")
            .split(' ')
            .map(|t| {
                let f: Vec<&str> = t.split('/').collect();
                SpotTokenSpec {
                    name: f[0].to_owned(),
                    sz_decimals: f[1].parse().unwrap(),
                    wei_decimals: f[2].parse().unwrap(),
                }
            })
            .collect()
    }

    fn field<'a>(event: &'a str, key: &str) -> &'a str {
        event.split(' ').find_map(|kv| kv.strip_prefix(key)).unwrap()
    }

    /// Every #115 run of 0x2a80930: status, the payer's and every other spot
    /// row, token_fees_collected, the context and the event must agree.
    #[test]
    fn registration_fee_transfer_matches_node115() {
        let mut lines = ORACLE.lines();
        let specs = tokens(lines.next().unwrap());
        let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
        let col = |name: &str| head.iter().position(|h| *h == name).unwrap();
        let mut counts = BTreeMap::<String, usize>::new();
        for line in lines {
            let f: Vec<&str> = line.split('\t').collect();
            let tag = f[col("tag")];
            let mut spot = SpotClearinghouse { tokens: specs.clone(), ..Default::default() };
            spot.user_states = users(f[col("users_before")]);
            spot.token_fees_collected = fees(f[col("fees_before")]);
            let reserve = f[col("reserve")] == "1";
            let token: usize = f[col("token")].parse().unwrap();
            let mut context = RegistrationContext { tag: u32::from(reserve), price: 777, token: token as u64 };
            let with_context = f[col("ctx_in")] == "ctx";
            let charge = RegistrationCharge { price: f[col("price")].parse().unwrap(), token, reserve };
            let got = pay_registration_fee(
                &mut spot,
                address(f[col("payer")]),
                charge,
                with_context.then_some(&mut context),
            );
            let status = f[col("status")];
            match &got {
                Ok(event) => {
                    assert_eq!(status, "0x1a2", "{tag}");
                    let e = f[col("event")];
                    assert_eq!(field(e, "users="), format!("{}/cap1", f[col("payer")]), "{tag}");
                    assert_eq!(event.users, vec![address(f[col("payer")])], "{tag}");
                    assert_eq!(field(e, "name="), event.token_name, "{tag}");
                    assert_eq!(field(e, "amount="), format!("{:016x}", event.amount.to_bits()), "{tag}");
                    assert_eq!(event.fees_saturated, f[col("alerts")] != "-", "{tag}");
                }
                Err(code) => {
                    assert_eq!(status, format!("{code:#x}"), "{tag}");
                    assert_eq!(f[col("event")], "-", "{tag}");
                }
            }
            assert_eq!(spot.user_states, users(f[col("users_after")]), "{tag}");
            assert_eq!(spot.token_fees_collected, fees(f[col("fees_after")]), "{tag}");
            let ctx = f[col("ctx_out")];
            if with_context {
                let (word, price) = ctx.split_once('/').unwrap();
                let word = u64::from_str_radix(word, 16).unwrap();
                assert_eq!((context.tag, context.price), (word as u32, price.parse().unwrap()), "{tag}");
            } else {
                assert_eq!(ctx, "null", "{tag}");
            }
            *counts.entry(status.to_owned()).or_default() += 1;
        }
        let want: BTreeMap<String, usize> = [("0x18f".to_owned(), 15), ("0x1a2".to_owned(), 33)].into();
        assert_eq!(counts, want);
    }

    const JOINED: &str =
        include_str!("../../../research/work-items/RE-007-i3920-register-asset-transfer/joined.tsv");

    /// `D:0/1000/100/0,2/50/0/9;Q:` (joined.tsv has no form field).
    fn joined_users(text: &str) -> Rows {
        let mut out = Rows::new();
        for user in text.split(';').filter(|_| text != "-") {
            let (who, rows) = user.split_once(':').unwrap();
            let row = out.entry(address(who)).or_default();
            for e in rows.split(',').filter(|e| !e.is_empty()) {
                let w: Vec<u64> = e.split('/').map(|x| x.parse().unwrap()).collect();
                row.insert(w[0] as usize, SpotBalance { total: w[1], hold: w[2], entry_ntl: w[3] });
            }
        }
        out
    }

    /// The handler 0x2c46270 run with the real transfer (joined.py): where #115
    /// reached the transfer, pay_registration_fee must give the handler's status
    /// and the same spot rows and fees, and a reserve deployment is counted only
    /// on success; where it did not, the round-9 charge check must refuse (or the
    /// request was free) and the ledger is unchanged.
    #[test]
    fn handler_with_the_real_transfer_matches_node115() {
        let mut lines = JOINED.lines();
        let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
        let col = |name: &str| head.iter().position(|h| *h == name).unwrap();
        let specs = tokens(ORACLE.lines().next().unwrap());
        let mut reached = 0;
        for line in lines {
            let f: Vec<&str> = line.split('\t').collect();
            let tag = f[col("tag")];
            let mut spot = SpotClearinghouse { tokens: specs.clone(), ..Default::default() };
            spot.user_states = joined_users(f[col("users_before")]);
            spot.token_fees_collected = fees(&format!("deque:{}", f[col("fees_before")].replace('-', "")));
            let price: u64 = f[col("price")].parse().unwrap();
            let token: usize = f[col("token")].parse().unwrap();
            let status = f[col("status")];
            let used: u64 = f[col("used")].parse().unwrap();
            let counted: u64 = f[col("row448")].parse().unwrap();
            if f[col("transfer")] == "-" {
                assert_eq!(f[col("users_after")], f[col("users_before")], "{tag}");
                if status == "0x18f" {
                    let entry = spot.user_states.get(&address("D")).and_then(|r| r.get(&token)).map(|b| (b.total, b.hold));
                    assert!(!dex_registry::registry::registration_charge_affordable(entry, price), "{tag}");
                }
                assert_eq!(counted, used, "{tag}");
                continue;
            }
            reached += 1;
            assert!(f[col("transfer")].ends_with("reserve=1 payer=D"), "{tag}");
            let charge = RegistrationCharge { price, token, reserve: true };
            let got = pay_registration_fee(&mut spot, address("D"), charge, None);
            assert_eq!(f[col("effect")], "row-2", "{tag}: committed before the transfer");
            match got {
                Ok(_) => assert_eq!((status, counted), ("0x1a2", used.saturating_add(1)), "{tag}"),
                Err(code) => assert_eq!((status, counted), (format!("{code:#x}").as_str(), used), "{tag}"),
            }
            assert_eq!(spot.user_states, joined_users(f[col("users_after")]), "{tag}");
            let after = f[col("fees_after")].replace('-', "");
            assert_eq!(spot.token_fees_collected, fees(&format!("deque:{after}")), "{tag}");
        }
        assert_eq!(reached, 9);
    }

    const DISPATCH: &str =
        include_str!("../../../research/work-items/RE-007-i3920-register-asset-dispatch/dispatch.tsv");

    /// The deploy dispatcher `0x2c47660` run around the handler
    /// (RE-007-i3920-register-asset-dispatch, raw tags 0 and 1): the signer
    /// pays, a sub-deployer from its own spot row while the deployer stays the
    /// owner, and where the transfer fails after the commit the dispatcher
    /// returns its 0x18f as the error result with the record kept. Nothing
    /// above the handler undoes the commit, and the model, which appends the
    /// record before `pay_registration_fee` runs, does not either.
    #[test]
    fn dispatcher_returns_the_transfer_failure_with_the_record_kept() {
        let mut lines = DISPATCH.lines();
        let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
        let col = |name: &str| head.iter().position(|h| *h == name).unwrap();
        let specs = tokens(ORACLE.lines().next().unwrap());
        let (mut reached, mut kept, mut by_sub_deployer) = (0, 0, 0);
        for line in lines {
            let f: Vec<&str> = line.split('\t').collect();
            let label = f[col("label")];
            let result = f[col("result")];
            let transfer = f[col("transfer")];
            if transfer == "-" {
                assert_eq!(f[col("users_after")], f[col("users_before")], "{label}");
                continue;
            }
            reached += 1;
            let payer = address(transfer.rsplit_once("payer=").unwrap().1);
            let signer: String = payer.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(signer, f[col("caller")], "{label}: the signer pays");
            if f[col("subs")] != "-" {
                by_sub_deployer += 1;
            }
            let mut spot = SpotClearinghouse { tokens: specs.clone(), ..Default::default() };
            spot.user_states = joined_users(f[col("users_before")]);
            spot.token_fees_collected = fees(&format!("deque:{}", f[col("fees_before")].replace('-', "")));
            let charge = RegistrationCharge {
                price: f[col("price")].parse().unwrap(),
                token: f[col("token")].parse().unwrap(),
                reserve: true,
            };
            let got = pay_registration_fee(&mut spot, payer, charge, None);
            assert_eq!(f[col("effect")], "row-2", "{label}: the record stays after the dispatcher");
            match got {
                Ok(_) => assert_eq!(result, "0xe", "{label}"),
                Err(code) => {
                    assert_eq!(result, format!("0xf:{code:#x}"), "{label}");
                    kept += 1;
                }
            }
            assert_eq!(spot.user_states, joined_users(f[col("users_after")]), "{label}");
            let after = f[col("fees_after")].replace('-', "");
            assert_eq!(spot.token_fees_collected, fees(&format!("deque:{after}")), "{label}");
        }
        assert_eq!((reached, kept, by_sub_deployer), (15, 5, 2));
    }

    #[test]
    fn a_failed_reservation_keeps_the_entry_it_created() {
        let mut spot = SpotClearinghouse {
            tokens: vec![SpotTokenSpec { name: "X".into(), sz_decimals: 0, wei_decimals: 0 }; 2],
            ..Default::default()
        };
        let payer = [9; 20];
        spot.user_states.entry(payer).or_default();
        let charge = RegistrationCharge { price: 1, token: 1, reserve: true };
        assert_eq!(pay_registration_fee(&mut spot, payer, charge, None), Err(TAG_REGISTRATION_UNPAID));
        assert_eq!(spot.user_states[&payer][&1], SpotBalance::default());
        assert!(spot.token_fees_collected.is_empty());
    }
}
