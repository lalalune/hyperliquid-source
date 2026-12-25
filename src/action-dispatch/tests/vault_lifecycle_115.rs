//! Vault lifecycles against the interpreted handlers of node #115.
//!
//! Each scenario of `vault_lifecycle_115.tsv` is a sequence of createVault,
//! vaultTransfer, vaultDistribute and vaultModify actions that the target's
//! arms (`0x283b2e0`, `0x283c6b0`, `0x283cf80`, `0x2bde430`) ran on state that
//! only their code has written. The handlers here have to print the same
//! replies and changes of state. Generator:
//! `research/work-items/RE-010-i3925-vaults-lifecycle-whole-calls`.
use action_dispatch::{
    accounts::AccountState,
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    checks::{DexState, TradingState},
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
    set_referrer::Moment,
    vault::{CloseOrder, Equity, FeeRoutes, RestingOrder, WithdrawalBook},
};
use node115_quantity_source::{Account, Context};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const VECTORS: &str = include_str!("data/vault_lifecycle_115.tsv");
const OK: u16 = 0x1a2;

/// Nobody trades for these vaults.
struct NoOrders;

impl WithdrawalBook for NoOrders {
    fn orders(&self, _: Address) -> Vec<RestingOrder> {
        Vec::new()
    }
    fn cancel(&mut self, _: Address, _: RestingOrder, _: u8, _: &mut Context) -> u8 {
        unreachable!()
    }
    fn finish_cancellations(&mut self, _: &mut Context) {}
    fn market(&self, _: u64) -> ((u64, u64), &[u8]) {
        unreachable!()
    }
    fn insert(&mut self, _: CloseOrder, _: &mut Context, _: &mut BTreeMap<Address, Equity>) {
        unreachable!()
    }
}

struct World {
    state: TradingState,
    accounts: AccountState,
    context: HandlerContext,
    made: Vec<Address>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 1970 is the year of every scenario.
fn packed(at: Moment) -> String {
    let (days, seconds, nanos) = at.parts();
    let date = 1970 << 13 | (days - 719_162) << 4 | 10;
    hex(&[
        date.to_le_bytes(),
        (seconds as i32).to_le_bytes(),
        (nanos as i32).to_le_bytes(),
    ]
    .concat())
}

fn number<T: std::str::FromStr>(text: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    text.parse().unwrap()
}

fn float(text: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(text, 16).unwrap())
}

impl World {
    fn who(&self, text: &str) -> Address {
        match text.strip_prefix('v') {
            Some(index) => self.made[number::<usize>(index)],
            None => [u8::from_str_radix(text, 16).unwrap(); 20],
        }
    }

    fn name(&self, key: &Address) -> String {
        match self.made.iter().position(|made| made == key) {
            Some(index) => format!("v{index}"),
            None if *key == [key[0]; 20] => hex(&key[..1]),
            None => hex(key),
        }
    }

    fn open(fields: &[&str]) -> Self {
        let mut world = Self {
            state: TradingState {
                dexes: vec![DexState::default()],
                ..Default::default()
            },
            accounts: AccountState::default(),
            context: HandlerContext {
                mode_b9a: number(fields[3]),
                ..Default::default()
            },
            made: Vec::new(),
        };
        let pairs = |text: &str| -> Vec<(Address, String)> {
            let split = text.split(' ').map(|pair| pair.split_once(':').unwrap());
            split
                .map(|(who, value)| (world.who(who), value.to_owned()))
                .collect()
        };
        let base = |value: String| Account {
            base: number(&value),
            ..Default::default()
        };
        let accounts = pairs(fields[6])
            .into_iter()
            .map(|(who, cash)| (who, base(cash)))
            .collect();
        let rates = pairs(fields[4])
            .into_iter()
            .map(|(who, rate)| (who, float(&rate)))
            .collect();
        let remainder = world.who(fields[5]);
        let ledger = Context {
            accounts,
            reserves: BTreeMap::new(),
            oracles: vec![],
            cap: 0,
        };
        world.accounts.weight_ledger = Some(ledger);
        world.accounts.vaults.price = Some(float(fields[2]));
        world.accounts.vaults.fee_routes = Some(FeeRoutes { rates, remainder });
        world.accounts.vaults.last_transfer = Moment::new(719_163, 0, 0);
        world
    }

    fn act(
        &mut self,
        user: Address,
        raw: &[u8],
        strings: &[(usize, &[u8])],
    ) -> Result<Option<Address>, u16> {
        self.context.transfer_classes = BTreeMap::from([(user, 0)]);
        self.state.users.entry(user).or_insert(None);
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::new()),
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0, 0],
            },
            restricted: &BTreeSet::new(),
            selector: &SelectorState::default(),
            state: &mut self.state,
            accounts: &mut self.accounts,
        };
        let action = ActionView {
            strings,
            ..ActionView::inline(raw)
        };
        let unexpected = |va: u64, _: &[u8]| panic!("unexpected resolver {va:#x}");
        let result = match gate.handle(action, user, &self.context, unexpected, |call| {
            call.arguments
        }) {
            Ok(HandlerResult::VaultCreated(key)) => Ok(Some(key)),
            Ok(HandlerResult::Success) => Ok(None),
            Ok(HandlerResult::Forwarded(HandlerArgs::VaultWithdrawal(pending))) => gate
                .finish_vault_withdrawal(pending, &mut NoOrders)
                .map(|()| None),
            Ok(other) => panic!("{other:?}"),
            Err(error) => Err(error),
        };
        result.map_err(|error| match error {
            DispatchError::Rejected(tag) => tag,
            DispatchError::DuplicateVault(_) => 0,
            DispatchError::UnknownVault(_) => 7,
            DispatchError::Overflow(_) => 0x154,
            other => panic!("{other:?}"),
        })
    }

    fn run(&mut self, fields: &[&str]) -> Option<Result<Option<Address>, u16>> {
        let mut raw = [0; 160];
        let mut word =
            |at: usize, value: u64| raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
        match fields[0] {
            "clock" => {
                let day = 719_162 + number::<i32>(fields[1]);
                self.context.now = Moment::new(day, number(fields[2]), number(fields[3]));
                None
            }
            "gain" => {
                let key = self.who(fields[1]);
                let ledger = self.accounts.weight_ledger.as_mut().unwrap();
                ledger.accounts.get_mut(&key).unwrap().base += number::<i64>(fields[2]);
                None
            }
            "create" => {
                let (name, description) = (fields[5].as_bytes(), fields[6].as_bytes());
                word(0, 0x86 + 7);
                if fields[3] != "-" {
                    word(8, 1);
                    word(0x10, number(fields[3]));
                }
                word(0x28, name.len() as u64);
                word(0x40, description.len() as u64);
                word(0x48, number(fields[2]));
                word(0x50, number(fields[4]));
                let result = self.act(
                    self.who(fields[1]),
                    &raw,
                    &[(0x18, name), (0x30, description)],
                );
                if let Ok(Some(key)) = result {
                    self.made.push(key);
                }
                Some(result)
            }
            "modify" => {
                word(0, 0x86 + 43);
                raw[8] = number(fields[3]);
                raw[9] = number(fields[4]);
                raw[10..30].copy_from_slice(&self.who(fields[2]));
                Some(self.act(self.who(fields[1]), &raw, &[]))
            }
            kind => {
                let transfer = kind == "transfer";
                word(0, 0x86 + if transfer { 44 } else { 42 });
                word(8, number(fields.last().unwrap()));
                raw[0x10..0x24].copy_from_slice(&self.who(fields[2]));
                if transfer {
                    raw[0x24] = number(fields[3]);
                }
                Some(self.act(self.who(fields[1]), &raw, &[]))
            }
        }
    }

    fn cash(&self) -> i64 {
        self.accounts
            .weight_ledger
            .as_ref()
            .unwrap()
            .accounts
            .values()
            .map(|row| row.base)
            .sum()
    }

    fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (key, account) in &self.accounts.weight_ledger.as_ref().unwrap().accounts {
            out.push(format!("cash\t{}\t{}", self.name(key), account.base));
        }
        let vaults = &self.accounts.vaults;
        for (key, row) in &vaults.rows {
            let flags = [
                row.closed,
                row.allow_deposits,
                row.always_close_on_withdraw,
                row.borrow_lend_enabled,
            ];
            out.push(format!(
                "vault\t{}\t{}\t{}\t{:016x}\t{:016x}\t{}\t{}\t{}\t{}",
                self.name(key),
                self.name(&row.leader),
                row.mode,
                row.commission.to_bits(),
                f64::from(row.lockup_seconds).to_bits(),
                packed(row.created.unwrap()),
                hex(&flags.map(u8::from)),
                row.name,
                row.description,
            ));
            let entry = |(user, entry): (&Address, &vaults::deposit::DepositorRecord)| {
                format!(
                    "entry\t{}\t{}\t{:016x}\t{}\t{}\t{}\t{}",
                    self.name(key),
                    self.name(user),
                    entry.weight.to_bits(),
                    entry.deposited_u64,
                    entry.net_i64,
                    hex(&entry.mid),
                    hex(&entry.timestamp_aux),
                )
            };
            let entries: Vec<_> = row.entries.iter().map(entry).collect();
            if entries.len() > 8 {
                let hash = entries
                    .join("\n")
                    .bytes()
                    .fold(0xcbf2_9ce4_8422_2325, |hash: u64, byte| {
                        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
                    });
                out.push(format!(
                    "entries\t{}\t{}\t{hash:016x}",
                    self.name(key),
                    entries.len()
                ));
            } else {
                out.extend(entries);
            }
        }
        for (key, primary) in &self.state.user_value {
            let secondary = self.state.secondary_value[key];
            out.push(format!(
                "totals\t{}\t{primary}\t{secondary}",
                self.name(key)
            ));
        }
        out.push(format!("sums\t{}\t{}", vaults.aggregate, vaults.fee_value));
        out.push(format!("last\t{}", packed(vaults.last_transfer.unwrap())));
        out
    }
}

/// The lines of one operation, sorted: the target keeps some rows in the
/// order of their insertion.
fn sorted(lines: &str) -> Vec<&str> {
    let mut lines: Vec<_> = lines.lines().collect();
    lines.sort_unstable();
    lines
}

/// Counts of scenarios, operations and applied operations, and the first
/// difference of each scenario that has one.
fn replay(vectors: &str) -> ([usize; 3], Vec<String>) {
    let (mut scenarios, mut operations, mut moved, mut differs) = (0, 0, 0, Vec::new());
    for scenario in vectors.split("scenario\t").skip(1) {
        let mut steps = scenario.split("\n> ");
        let (header, start) = steps.next().unwrap().split_once('\n').unwrap();
        let fields: Vec<_> = std::iter::once("scenario")
            .chain(header.split('\t'))
            .collect();
        let mut world = World::open(&fields);
        let mut before = world.lines();
        assert_eq!(sorted(&before.join("\n")), sorted(start), "{header}");
        scenarios += 1;
        for step in steps {
            let (operation, expected) = step.split_once('\n').unwrap_or((step, ""));
            let fields: Vec<_> = operation.split('\t').collect();
            let held = world.cash();
            let result = world.run(&fields);
            let gained = if fields[0] == "gain" {
                number(fields[2])
            } else {
                0
            };
            assert_eq!(world.cash(), held + gained, "{header}: {operation}");
            let mut printed = String::new();
            match result {
                Some(Ok(Some(key))) => writeln!(printed, "reply\t{}", hex(&key)).unwrap(),
                Some(Ok(None)) => writeln!(printed, "reply\t{OK:x}").unwrap(),
                Some(Err(tag)) => writeln!(printed, "reply\t{tag:x}").unwrap(),
                None => {}
            }
            moved += usize::from(matches!(result, Some(Ok(_))));
            let after = world.lines();
            for line in before.iter().filter(|line| !after.contains(line)) {
                writeln!(printed, "-{line}").unwrap();
            }
            for line in after.iter().filter(|line| !before.contains(line)) {
                writeln!(printed, "+{line}").unwrap();
            }
            before = after;
            operations += 1;
            if sorted(&printed) != sorted(expected.trim_end()) {
                differs.push(format!(
                    "{header}\n> {operation}\n#115:\n{expected}\nhere:\n{printed}"
                ));
                break;
            }
        }
    }
    ([scenarios, operations, moved], differs)
}

#[test]
fn vault_lifecycles_match_the_handlers_of_node_115() {
    let (counts, differs) = replay(VECTORS);
    assert!(
        differs.is_empty(),
        "{} scenarios differ\n{}",
        differs.len(),
        differs.join("\n\n")
    );
    // Scenarios, operations and the `ok` replies of the packet's records.
    assert_eq!(counts, [54, 2083, 633]);
}

/// One changed digit of any kind of line is a difference.
#[test]
fn a_changed_digit_of_the_vectors_is_reported() {
    for kind in [
        "\nreply\t",
        "\n+cash\t",
        "\n+vault\t",
        "\n+entry\t",
        "\n+entries\t",
        "\n+totals\t",
        "\n+sums\t",
        "\n+last\t",
    ] {
        let line = VECTORS.rfind(kind).unwrap() + 1;
        let end = line + VECTORS[line..].find('\n').unwrap();
        let digit = line
            + VECTORS[line..end]
                .rfind(|c: char| c.is_ascii_digit())
                .unwrap();
        let changed = if &VECTORS[digit..=digit] == "1" {
            "2"
        } else {
            "1"
        };
        let vectors = [&VECTORS[..digit], changed, &VECTORS[digit + 1..]].concat();
        assert_eq!(replay(&vectors).1.len(), 1, "{kind:?}");
    }
}
