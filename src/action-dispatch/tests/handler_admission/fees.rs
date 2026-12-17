use super::*;
use ::vaults::sub_account::ExistingSubAccount;
use action_dispatch::{
    accounts::AccountState, set_referrer::Moment, sub_accounts::AccountSettings,
};
use node115_daycount_date::node115_date_from_ce_days;

fn trial(
    gate: &mut Admission<'_>,
    ctx: &HandlerContext,
    user: Address,
    values: [&str; 4],
) -> Result<HandlerResult<()>, DispatchError> {
    let mut raw = bytes(55);
    let inputs = [0x20, 8, 0x50, 0x38];
    let strings = std::array::from_fn::<_, 4, _>(|i| {
        put(&mut raw, inputs[i] + 16, values[i].len() as u64);
        (inputs[i], values[i].as_bytes())
    });
    gate.handle(
        ActionView {
            strings: &strings,
            ..ActionView::inline(&raw)
        },
        user,
        ctx,
        unexpected,
        |_| panic!("fee trial forwarded"),
    )
}

#[test]
fn trial_checks_original_membership_after_mode_before_payload() {
    let aliases = [AliasRow {
        hash: 0,
        key: USER,
        target: OTHER,
    }];
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: AliasTable {
            rows: &aliases,
            ..empty_table()
        },
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut ctx = HandlerContext {
        mode_b9a: 3,
        ..Default::default()
    };
    gate.accounts.fees.disabled = 1;
    let long = "2".repeat(101);
    assert_eq!(
        trial(&mut gate, &ctx, USER, [&long; 4]),
        Err(Rejected(0x91))
    );
    ctx.mode_b9a = 2;
    assert_eq!(
        trial(&mut gate, &ctx, USER, [&long; 4]),
        Err(Rejected(0xea))
    );
    gate.aliases = empty_table();
    assert_eq!(
        trial(&mut gate, &ctx, USER, [&long; 4]),
        Err(Rejected(0x14d))
    );
    gate.accounts.fees.disabled = 0;
    assert_eq!(
        trial(&mut gate, &ctx, USER, [&long; 4]),
        Err(Rejected(0x158))
    );
    assert_eq!(
        trial(&mut gate, &ctx, USER, ["nan", &long, "", ""]),
        Err(Rejected(0xb0))
    );
    assert_eq!(
        trial(&mut gate, &ctx, USER, ["0", "0", "1e-3", "1"]),
        Err(Rejected(0x14a))
    );
    assert!(gate.accounts.sub_accounts.settings.is_empty());
}

#[test]
fn trial_rates_propagate_to_children_and_preserve_the_original_lanes() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let ctx = HandlerContext {
        now: Moment::new(719163, 86399, 0),
        ..Default::default()
    };
    gate.accounts.sub_accounts.default_rates = [0.002, 0., 0.003, 0.];
    gate.accounts
        .sub_accounts
        .children
        .insert(USER, vec![child(OTHER)]);
    gate.accounts.fees.last_trial.insert(USER, 719163 - 90);
    gate.accounts.fees.templates = vec![[0.001, 0., 0.002, 0.]];
    gate.accounts.fees.discounts = vec![[0., 0.25], [1., 0.75], [0., 0.5]];
    gate.accounts.fees.alternatives = vec![[77., -0.0001]];
    let values = ["1e-3", "-0.0001", "0.002", "-0.0001"];
    assert_eq!(
        trial(&mut gate, &ctx, USER, values),
        Ok(HandlerResult::Success)
    );
    let settings = &gate.accounts.sub_accounts.settings;
    assert_eq!(settings.len(), 2);
    assert_eq!(settings[&USER], settings[&OTHER]);
    let row = settings[&USER];
    assert_eq!(row.rates, [0.00075, -0.0001, 0.0015, -0.0001, 0.]);
    let (end, extra) = row.extra.unwrap();
    assert_eq!(end.get(), node115_date_from_ce_days(719177));
    assert_eq!(
        extra,
        [0.001, -0.0001, 0.002, -0.0001, 0.002, 0., 0.003, 0.]
    );
    assert_eq!(
        trial(&mut gate, &ctx, USER, ["bad"; 4]),
        Err(Rejected(0x149))
    );
}

fn child(address: Address) -> ExistingSubAccount {
    ExistingSubAccount {
        address,
        label: String::new(),
    }
}

fn key(text: &str) -> Address {
    match text {
        "250" => [0xff; 20],
        "251" => [0xfe; 20],
        _ => {
            let mut key = [0x77; 20];
            key[12..].copy_from_slice(&text.parse::<u64>().unwrap().to_be_bytes());
            key
        }
    }
}

fn rows<const N: usize>(text: &str) -> Vec<[f64; N]> {
    text.split(';')
        .filter(|&s| s != "~")
        .map(|s| {
            s.split(',')
                .map(|v| f64::from_bits(hex(v)))
                .collect::<Vec<_>>()
                .try_into()
                .unwrap()
        })
        .collect()
}

fn accounts(text: &str) -> AccountState {
    let mut a = AccountState::default();
    for record in text.split(';').filter(|&s| s != "~") {
        let mut fields = record.split(':');
        let id = key(fields.next().unwrap());
        let last = fields.next().unwrap();
        if last != "n" {
            a.fees.last_trial.insert(id, last.parse().unwrap());
        }
        let custom = fields.next().unwrap();
        if custom == "n" {
            continue;
        }
        let v = custom.split(',').collect::<Vec<_>>();
        let f = |i: usize| f64::from_bits(hex(v[i]));
        let extra = if v[13] == "n" {
            None
        } else {
            let end = node115_date_from_ce_days(v[13].parse().unwrap());
            Some((end.try_into().unwrap(), std::array::from_fn(|i| f(i + 5))))
        };
        a.sub_accounts.settings.insert(
            id,
            AccountSettings {
                rates: std::array::from_fn(f),
                extra,
                factor: f(14),
            },
        );
    }
    a
}

type SettingsBits = ([u64; 5], Option<(u32, [u64; 8])>, u64);

fn bits(row: &AccountSettings) -> SettingsBits {
    (
        row.rates.map(f64::to_bits),
        row.extra.map(|(date, v)| (date.get(), v.map(f64::to_bits))),
        row.factor.to_bits(),
    )
}

#[test]
fn trial_dispatch_against_the_existing_fee_trial_state_corpus() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../node115-fee-trial/tests/states.tsv"
    );
    let input = std::fs::read_to_string(path).unwrap();
    let mut count = 0;
    for (index, line) in input.lines().enumerate() {
        let v = line.split('\t').collect::<Vec<_>>();
        let user = key(v[1]);
        let mut a = accounts(v[7]);
        a.fees.disabled = v[2].parse().unwrap();
        a.sub_accounts.default_rates = rows(v[3])[0];
        a.fees.templates = rows(v[4]);
        a.fees.alternatives = rows(v[5]);
        a.fees.discounts = rows(v[6]);
        let children = v[9]
            .split(',')
            .filter(|&s| s != "~")
            .map(|s| child(key(s)))
            .collect();
        a.sub_accounts.children.insert(user, children);
        let ctx = HandlerContext {
            now: Moment::new(v[0].parse().unwrap(), 0, 0),
            ..Default::default()
        };
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(user, ALIAS)])),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &Default::default(),
            state: &mut state(),
            accounts: &mut a,
        };
        let values = v[8].split(',').collect::<Vec<_>>().try_into().unwrap();
        let expected = match v[10] {
            "418" => Ok(HandlerResult::Success),
            "overflow" => Err(TrialDateOverflow),
            status => Err(Rejected(status.parse().unwrap())),
        };
        assert_eq!(
            trial(&mut gate, &ctx, user, values),
            expected,
            "case {index}"
        );
        let want = accounts(v[11]);
        assert_eq!(a.fees.last_trial, want.fees.last_trial, "case {index}");
        assert_eq!(
            a.sub_accounts.settings.len(),
            want.sub_accounts.settings.len(),
            "case {index}"
        );
        for (id, row) in &want.sub_accounts.settings {
            assert_eq!(
                bits(&a.sub_accounts.settings[id]),
                bits(row),
                "case {index}"
            );
        }
        count += 1;
    }
    assert_eq!(count, 4500);
}
