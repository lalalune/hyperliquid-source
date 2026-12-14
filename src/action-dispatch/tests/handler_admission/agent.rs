use super::*;
use ::vaults::sub_account::ExistingSubAccount;
use action_dispatch::{
    accounts::AccountState,
    agent::Update,
    schedule_cancel::{Moment, Volume},
};
use node115_daycount_date::node115_date_from_ce_days as pack_day;
use serde::Deserialize;

const CASES: &str =
    include_str!("../../../../research/work-items/RE-010-node115-agent-approval/cases.jsonl");

#[derive(Deserialize)]
struct Case {
    name: Option<String>,
    user: String,
    zero: bool,
    alias: bool,
    mode: u8,
    collision: i8,
    pending: u8,
    amount: u64,
    child: u64,
    now: (u32, u32, u32),
    write: Option<Initial>,
    expected: serde_json::Value,
}

#[derive(Deserialize, Debug, PartialEq)]
struct Expected {
    code: Option<u16>,
    kind: Option<String>,
    label: Option<String>,
    deadline: Option<(u32, u32, u32)>,
    limit: Option<u64>,
}

fn compare_time(t: Moment) -> (u32, u32, u32) {
    let (d, s, n) = t.fields();
    (pack_day(d), s, n)
}

#[test]
fn approval_matches_the_three_native_call_sites_and_errors() {
    assert_eq!(CASES.lines().count(), 407);
    assert_eq!(WRITES.lines().count(), 167);
    for line in CASES.lines().chain(WRITES.lines()) {
        let c: Case = serde_json::from_str(line).unwrap();
        let user = address(&c.user);
        let agent = if c.zero {
            [0; 20]
        } else {
            std::array::from_fn(|i| 61 + i as u8)
        };
        let alias = std::array::from_fn(|i| 31 + i as u8);
        let target = if c.alias { alias } else { user };
        let (packed, sec, nano) = c.now;
        let day = [719_163, 730_179, 95_745_399]
            .into_iter()
            .find(|&day| pack_day(day) == packed)
            .unwrap();
        let mut ctx = HandlerContext {
            mode_b9a: c.mode,
            now: action_dispatch::set_referrer::Moment::new(day, sec, nano),
            ..Default::default()
        };
        let mut accounts = AccountState::default();
        let records = &mut ctx.cancel_volumes;
        records.perpetual.resize_with(2, Default::default);
        let key = if c.collision > 0 { agent } else { alias };
        match c.collision.abs() {
            0 => {}
            1 => {
                records.perpetual[1].insert(key, Volume::default());
            }
            2 => {
                records.spot.insert(key, Volume::default());
            }
            _ => unreachable!(),
        }
        if c.pending != 0 {
            accounts
                .agents
                .named
                .followups
                .insert(if c.pending == 1 { user } else { alias }, BTreeSet::new());
        }
        if c.amount > 0 {
            records.spot.insert(
                user,
                Volume {
                    scaled: c.amount,
                    raw: 11,
                },
            );
        }
        if c.child > 0 {
            let child = std::array::from_fn(|i| 91 + i as u8);
            accounts.sub_accounts.children.insert(
                user,
                [[0; 20], child]
                    .map(|address| ExistingSubAccount {
                        address,
                        label: String::new(),
                    })
                    .to_vec(),
            );
            records.perpetual[0].insert(
                child,
                Volume {
                    scaled: c.child,
                    raw: 23,
                },
            );
        }
        let aliases = if c.alias {
            BTreeMap::from([(user, alias)])
        } else {
            BTreeMap::new()
        };
        let mut gate = Admission {
            overrides: Overrides::Tree(&aliases),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &Default::default(),
            state: &mut state(),
            accounts: &mut accounts,
        };
        let mut data = bytes(1);
        let input = c.name.as_deref().unwrap_or_default().as_bytes();
        let (cap, len) = if c.name.is_none() {
            (1 << 63, u64::MAX)
        } else {
            (input.len() as u64, input.len() as u64)
        };
        put(&mut data, 8, cap);
        put(&mut data, 16, u64::MAX);
        put(&mut data, 24, len);
        data[0x48..0x5c].copy_from_slice(&agent);
        let action = ActionView {
            strings: &[(8, input)],
            ..ActionView::inline(&data)
        };
        if let Some(init) = c.write {
            init.install(
                gate.accounts,
                user,
                alias,
                std::array::from_fn(|i| 61 + i as u8),
            );
            let expected: Written = serde_json::from_value(c.expected).unwrap();
            let result = gate.handle(action, user, &ctx, unexpected, |_| panic!("agent escaped"));
            expected.check(gate.accounts, user, result, line);
            if expected.pending.is_some() {
                let mut data = bytes(1);
                put(&mut data, 8, 1 << 63);
                let blocked =
                    gate.handle(ActionView::inline(&data), user, &ctx, unexpected, |_| ());
                assert_eq!(blocked, Err(Rejected(0x173)));
            }
            continue;
        }
        assert_eq!(gate.admit(&action, user, unexpected), Ok(target), "{line}");
        let actual = match gate.accounts.prepare_agent(&action, user, &ctx) {
            Ok(update) => {
                let (kind, label, deadline, limit) = match update {
                    Update::Primary {
                        agent: a,
                        valid_until,
                    } => {
                        assert_eq!(agent, a);
                        ("primary", None, valid_until, None)
                    }
                    Update::Remove(name) => ("remove", Some(name), None, None),
                    Update::Extra {
                        name,
                        agent: a,
                        valid_until,
                        bonus,
                    } => {
                        assert_eq!(agent, a);
                        ("extra", Some(name), valid_until, Some(bonus))
                    }
                };
                Expected {
                    code: None,
                    kind: Some(kind.into()),
                    label: label.map(str::to_owned),
                    deadline: deadline.map(compare_time),
                    limit,
                }
            }
            Err(Rejected(code)) => Expected {
                code: Some(code),
                kind: None,
                label: None,
                deadline: None,
                limit: None,
            },
            other => panic!("{line} -> {other:?}"),
        };
        assert_eq!(
            actual,
            serde_json::from_value::<Expected>(c.expected).unwrap(),
            "{line}"
        );
    }
}

#[test]
fn approval_checks_both_keys_before_detached_fields_and_chain_only_for_extra() {
    let mut data = bytes(1);
    put(&mut data, 24, 1);
    data[0x48..0x5c].copy_from_slice(&OTHER);
    let ctx = HandlerContext {
        now: action_dispatch::set_referrer::Moment::new(719_163, 17, 0),
        ..Default::default()
    };
    let run = |raw: &[u8], text: &[u8], restricted: BTreeSet<Address>| {
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
            aliases: empty_table(),
            restricted: &restricted,
            selector: &Default::default(),
            state: &mut state(),
            accounts: &mut Default::default(),
        };
        let action = ActionView {
            strings: &[(8, text)],
            ..ActionView::inline(raw)
        };
        gate.handle(action, USER, &ctx, unexpected, |_| ())
    };
    for key in [USER, ALIAS] {
        assert_eq!(
            run(&data, &[0xff], BTreeSet::from([key])),
            Err(Rejected(0x120))
        );
    }
    assert_eq!(run(&data[..0x5b], b"a", BTreeSet::new()), Err(Truncated));
    assert_eq!(run(&data, &[], BTreeSet::new()), Err(InvalidReference(8)));
    assert_eq!(run(&data, &[0xff], BTreeSet::new()), Err(InvalidText(8)));
    assert_eq!(run(&data, b"a", BTreeSet::new()), Err(InvalidChain(0)));
    data[0x48..0x5c].fill(0);
    assert_eq!(run(&data, b"a", BTreeSet::new()), Err(Rejected(0x5c)));
    put(&mut data, 24, 0);
    assert_eq!(run(&data, b"", BTreeSet::new()), Ok(HandlerResult::Success));
}

const WRITES: &str =
    include_str!("../../../../research/work-items/RE-010-node115-agent-approval/writes.jsonl");

#[derive(Default, Deserialize)]
#[serde(default)]
struct Initial {
    primary: u8,
    used: u8,
    count: Option<usize>,
    repeat: bool,
    vaults: bool,
}

type Stamp = (u32, u32, u32);

#[derive(Deserialize)]
struct Written {
    code: Option<u16>,
    limit: Option<u64>,
    primary: Option<(String, Option<Stamp>)>,
    pending: Option<(String, Stamp)>,
    extras: Option<Vec<(String, String, Option<Stamp>)>>,
    owners: Vec<(String, String)>,
}

fn opaque(stamp: Option<Stamp>) -> [u8; 12] {
    let (d, s, n) = stamp.unwrap_or_default();
    [d, s, n]
        .map(u32::to_le_bytes)
        .as_flattened()
        .try_into()
        .unwrap()
}

impl Initial {
    fn install(self, accounts: &mut AccountState, user: Address, alias: Address, agent: Address) {
        use action_dispatch::agent::Primary;
        let state = &mut accounts.agents;
        let time = Moment::new(719_163, 17, 123_000_000).unwrap();
        if self.primary != 0 {
            let previous = if self.primary == 2 { agent } else { [74; 20] };
            state.owners.insert(previous, user);
            state.primary.insert(
                user,
                Primary {
                    agent: previous,
                    valid_until: Some(time),
                },
            );
        }
        if let Some(count) = self.count {
            let list = state.named.agents.entry(user).or_default();
            for i in 0..count {
                let key = [i as u8 + 1; 20];
                state.owners.insert(key, user);
                list.push(l1_shared::agent_erase::Agent {
                    name: if self.repeat && i == 2 {
                        "n0".into()
                    } else {
                        format!("n{i}")
                    },
                    address: key,
                    opaque: opaque(Some(compare_time(time))),
                });
            }
        }
        if self.used != 0 {
            state
                .owners
                .insert(agent, if self.used == 1 { user } else { alias });
        }
        if self.vaults {
            for (i, leader) in [user, user, alias].into_iter().enumerate() {
                let row = accounts.vaults.rows.entry([i as u8; 20]).or_default();
                row.leader = leader;
                row.closed = i == 1;
                row.name = "label".into();
            }
        }
    }
}

impl Written {
    fn check(
        &self,
        accounts: &AccountState,
        user: Address,
        result: Result<HandlerResult<()>, DispatchError>,
        line: &str,
    ) {
        let expected = match self.code {
            None => Ok(HandlerResult::Success),
            Some(0x5a) => Err(AgentLimit(self.limit.unwrap())),
            Some(code) => Err(Rejected(code)),
        };
        assert_eq!(result, expected, "{line}");
        let state = &accounts.agents;
        assert_eq!(state.primary.len(), usize::from(self.primary.is_some()));
        assert_eq!(
            state
                .primary
                .get(&user)
                .map(|p| (p.agent, p.valid_until.map(compare_time))),
            self.primary.as_ref().map(|(k, t)| (address(k), *t)),
            "{line}"
        );
        assert_eq!(
            state.owners,
            self.owners
                .iter()
                .map(|(k, v)| (address(k), address(v)))
                .collect(),
            "{line}"
        );
        assert_eq!(state.named.agents.len(), usize::from(self.extras.is_some()));
        assert_eq!(
            state.named.agents.get(&user),
            self.extras
                .as_ref()
                .map(|xs| xs
                    .iter()
                    .map(|(n, k, t)| l1_shared::agent_erase::Agent {
                        name: n.clone(),
                        address: address(k),
                        opaque: opaque(*t)
                    })
                    .collect::<Vec<_>>())
                .as_ref(),
            "{line}"
        );
        assert_eq!(
            state.named.followups.len(),
            usize::from(self.pending.is_some())
        );
        if let Some((key, stamp)) = &self.pending {
            let set = &state.named.followups[&user];
            assert_eq!(set.len(), 1);
            let row = set.first().unwrap();
            assert_eq!(row.agent, address(key), "{line}");
            let (d, s, n) = row.at.parts();
            assert_eq!((pack_day(d), s, n), *stamp, "{line}");
        }
    }
}

#[test]
fn membership_in_any_live_account_index_precedes_expiry() {
    let mut accounts = AccountState::default();
    accounts.vaults.other_dex_users.insert(USER);
    accounts.rewards.spot.user_states.entry(ALIAS).or_default();
    accounts.weight_ledger = Some(node115_quantity_source::Context {
        accounts: BTreeMap::from([(OTHER, Default::default())]),
        reserves: BTreeMap::new(),
        oracles: vec![],
        cap: 0,
    });
    let ctx = HandlerContext {
        now: action_dispatch::set_referrer::Moment::new(719_163, 17, 0),
        ..Default::default()
    };
    for key in [USER, ALIAS, OTHER, [0; 20]] {
        let mut data = bytes(1);
        let name = b"valid_until 0";
        put(&mut data, 24, name.len() as u64);
        data[0x48..0x5c].copy_from_slice(&key);
        let action = ActionView {
            strings: &[(8, name)],
            ..ActionView::inline(&data)
        };
        assert_eq!(
            accounts.prepare_agent(&action, [5; 20], &ctx),
            Err(Rejected(if key == [0; 20] { 0x58 } else { 0x55 }))
        );
    }
}
