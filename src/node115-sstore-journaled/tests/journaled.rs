//! Replays logical vectors projected from three target-validated models
//! (`research/work-items/RE-011-node115-sstore-journaled-db/project_vectors.py`)
//! and checks binary-derived cache-database and journal-undo rules.
use node115_sstore_journaled::*;
use std::collections::{BTreeMap, BTreeSet};

/// Each projected case has one target address and one key; the projection
/// verified that every journal record carries exactly these two values.
const ADDRESS: Address = [0x5a; 20];
const KEY: Word = [0x1111, 0x2222, 0x3333, 0x4444];
const OTHER_KEY: Word = [0x9999, 0, 0, 1];
const ZERO: Word = [0; 4];

fn parse_word(hex: &str) -> Word {
    assert!(hex.len() <= 64, "word too long");
    let padded = format!("{hex:0>64}");
    let mut w = [0u64; 4];
    for (k, limb) in w.iter_mut().enumerate() {
        let at = 64 - 16 * (k + 1);
        *limb = u64::from_str_radix(&padded[at..at + 16], 16).unwrap();
    }
    w
}

fn dictionary(text: &str) -> Vec<Word> {
    if text.is_empty() {
        return vec![];
    }
    text.split(',').map(parse_word).collect()
}

fn word(dict: &[Word], r: &str) -> Word {
    dict[r.parse::<usize>().unwrap()]
}

fn slot(dict: &[Word], text: &str) -> Option<Slot> {
    if text == "-" {
        return None;
    }
    let f: Vec<&str> = text.split(':').collect();
    Some(Slot {
        original: word(dict, f[0]),
        present: word(dict, f[1]),
        transaction_id: f[2].parse().unwrap(),
        cold: f[3].parse().unwrap(),
    })
}

fn access(class: &str) -> AccessList {
    match class {
        "n" | "-" => AccessList::new(),
        "e" => BTreeMap::from([(ADDRESS, BTreeSet::new())]),
        "o" => BTreeMap::from([(ADDRESS, BTreeSet::from([OTHER_KEY]))]),
        "k" => BTreeMap::from([(ADDRESS, BTreeSet::from([OTHER_KEY, KEY]))]),
        _ => panic!("access class {class}"),
    }
}

fn journal(dict: &[Word], text: &str) -> Vec<Entry> {
    if text == "-" {
        return vec![];
    }
    text.split(',')
        .map(|e| match e {
            "2" => Entry::AccountTouched { address: ADDRESS },
            "9" => Entry::StorageWarmed {
                address: ADDRESS,
                key: KEY,
            },
            _ => Entry::StorageChanged {
                address: ADDRESS,
                key: KEY,
                had_value: word(dict, e.strip_prefix("8:").unwrap()),
            },
        })
        .collect()
}

fn split3(line: &str) -> (Vec<&str>, Vec<&str>, Vec<Word>) {
    let mut parts = line.split(" | ");
    let input = parts.next().unwrap().split(' ').collect();
    let output = parts.next().unwrap().split(' ').collect();
    let dict = dictionary(parts.next().unwrap_or(""));
    assert!(parts.next().is_none());
    (input, output, dict)
}

/// The `0x5441fe0` boundary stub of the family-A model: one value per case.
struct Fixed {
    value: Word,
    calls: Vec<(Address, Word)>,
}

impl StorageDatabase for Fixed {
    fn storage(&mut self, address: &Address, key: &Word) -> Word {
        self.calls.push((*address, *key));
        self.value
    }
}

struct FamilyA {
    fn_load: bool,
    skip: bool,
    host: Host,
    new: Word,
    db: Word,
    expected: Vec<String>,
    dict: Vec<Word>,
}

fn family_a() -> BTreeMap<usize, FamilyA> {
    let mut out = BTreeMap::new();
    for line in include_str!("journaled-family-a.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let (x, e, dict) = split3(line);
        let mut host = Host {
            transaction_id: x[2].parse().unwrap(),
            access_list: access(x[6]),
            ..Host::default()
        };
        if x[4] != "-" {
            let mut account = Account {
                status: x[4].parse().unwrap(),
                ..Account::default()
            };
            if let Some(s) = slot(&dict, x[5]) {
                account.storage.insert(KEY, s);
            }
            host.accounts.insert(ADDRESS, account);
        }
        let case = FamilyA {
            fn_load: x[0] == "L",
            skip: x[3] == "1",
            new: if x[7] == "-" { ZERO } else { word(&dict, x[7]) },
            db: if x[8] == "-" { ZERO } else { word(&dict, x[8]) },
            host,
            expected: e.iter().map(|s| s.to_string()).collect(),
            dict,
        };
        out.insert(x[1].parse().unwrap(), case);
    }
    assert_eq!(out.len(), 3400);
    out
}

fn check_store_effects(c: &FamilyA, host: &Host, calls: &[(Address, Word)], label: &str) {
    let e = &c.expected;
    let account = host.accounts.get(&ADDRESS);
    assert_eq!(
        account.and_then(|a| a.storage.get(&KEY)).copied(),
        slot(&c.dict, &e[1]),
        "{label} slot"
    );
    assert_eq!(host.journal, journal(&c.dict, &e[2]), "{label} journal");
    let status = account.map(|a| a.status.to_string()).unwrap_or("-".into());
    assert_eq!(status, e[3], "{label} status");
    assert_eq!(calls.len().to_string(), e[4], "{label} database reads");
    assert!(
        calls.iter().all(|&(a, k)| a == ADDRESS && k == KEY),
        "{label} read key"
    );
    if let Some(a) = account {
        assert_eq!(
            a.storage.keys().copied().collect::<Vec<_>>(),
            a.storage
                .get(&KEY)
                .map(|_| KEY)
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
}

/// SLOAD handler A executed over every family-A load row (emulate.py stubs
/// the loader with the row's result): the full model must give the handler's
/// status, gas and stack top and the row's loader effects, and the skip flag
/// the handler passed to its loader must be the row's.
#[test]
fn sload_over_family_a_load_rows_matches_executed_0x2993ff0() {
    let cases = family_a();
    let mut n = 0;
    for line in include_str!("emulated-sload-rows.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let (x, e) = line.split_once(" | ").unwrap();
        let x: Vec<&str> = x.split(' ').collect();
        let e: Vec<&str> = e.split(' ').collect();
        let case: usize = x[0].parse().unwrap();
        let c = &cases[&case];
        assert!(c.fn_load, "row {case} is a load");
        let depth: usize = x[4].parse().unwrap();
        let mut stack = vec![OTHER_KEY; depth - 1];
        stack.push(KEY);
        let mut i = Interpreter {
            address: ADDRESS,
            stack,
            is_static: false,
            spec: x[1].parse().unwrap(),
            gas_remaining: x[2].parse().unwrap(),
            reserve: 0,
            host_spent: 0,
            refund: 0,
        };
        let p = GasTable {
            fixed: 0,
            set: 0,
            reset: 0,
            clear_refund: 0,
            sentry: 0,
            cold_gate: x[3].parse().unwrap(),
            cold_surcharge: 0,
            restore_zero: 0,
            restore_nonzero: 0,
            host_reserve: 0,
        };
        let mut host = c.host.clone();
        let mut db = Fixed {
            value: c.db,
            calls: vec![],
        };
        let label = format!("SLOAD row {case}");
        let status = sload(&mut i, &mut host, &mut db, &p);
        assert_eq!(format!("{:02x}", status as u8), e[0], "{label} status");
        assert_eq!(i.gas_remaining.to_string(), e[1], "{label} gas");
        assert_eq!(i.stack.len(), depth, "{label} depth");
        assert_eq!(i.stack[depth - 1], parse_word(e[2]), "{label} top");
        assert_eq!(
            e[3] == "1",
            c.skip,
            "{label} skip flag passed to the loader"
        );
        check_store_effects(c, &host, &db.calls, &label);
        n += 1;
    }
    assert_eq!(n, 1700);
}

#[test]
fn family_a_loader_and_store_match_validated_model() {
    let (mut loads, mut stores) = (0, 0);
    for (case, c) in family_a() {
        let mut host = c.host.clone();
        let mut db = Fixed {
            value: c.db,
            calls: vec![],
        };
        let label = format!("A case {case}");
        if c.fn_load {
            let Host {
                accounts,
                journal,
                access_list,
                transaction_id,
                ..
            } = &mut host;
            let got = load(
                LoadArgs {
                    account: accounts.get_mut(&ADDRESS).unwrap(),
                    journal,
                    access_list,
                    database: &mut db,
                    transaction_id: *transaction_id,
                    address: ADDRESS,
                },
                &KEY,
                c.skip,
            );
            assert_eq!((got as u8).to_string(), c.expected[0], "{label} dl");
            loads += 1;
        } else {
            let got = store(&mut host, &mut db, &ADDRESS, &KEY, &c.new, c.skip);
            let text = match got {
                StoreResult::Failed { kind_bit: false } => "F".to_string(),
                StoreResult::Failed { kind_bit: true } => panic!("native stores write kind 0"),
                StoreResult::Stored {
                    original,
                    present,
                    new,
                    cold,
                } => {
                    let r: Vec<&str> = c.expected[0].split(':').collect();
                    assert_eq!(
                        (original, present, new),
                        (
                            word(&c.dict, r[0]),
                            word(&c.dict, r[1]),
                            word(&c.dict, r[2])
                        ),
                        "{label} result words"
                    );
                    format!("{}:{}:{}:{}", r[0], r[1], r[2], cold as u8)
                }
            };
            assert_eq!(text, c.expected[0], "{label} result");
            stores += 1;
        }
        check_store_effects(&c, &host, &db.calls, &label);
    }
    assert_eq!((loads, stores), (1700, 1700));
}

/// The raw read results of the family-B model (`0x3d48970`, `0x3d48700`).
struct Reader {
    account: Read<AccountInfo>,
    storage: Read<Word>,
    events: String,
}

impl StateReader for Reader {
    fn read_account(&mut self, _address: &Address) -> Read<AccountInfo> {
        self.events.push('A');
        self.account.clone()
    }
    fn read_storage(&mut self, address: &Address, key: &Word) -> Read<Word> {
        assert_eq!((*address, *key), (ADDRESS, KEY));
        self.events.push('S');
        self.storage.clone()
    }
}

fn read<T: Clone>(kind: &str, value: T) -> Read<T> {
    match kind {
        "M" => Read::Absent,
        "E" => Read::Failed,
        "F" => Read::Found(value),
        _ => panic!("read kind {kind}"),
    }
}

#[test]
fn family_b_loader_with_inline_state_read_matches_validated_model() {
    let mut count = 0;
    let info = AccountInfo::not_existing();
    for line in include_str!("journaled-family-b.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let (x, e, dict) = split3(line);
        let label = format!("B case {}", x[1]);
        let mut account = Account {
            status: x[4].parse().unwrap(),
            ..Account::default()
        };
        if let Some(s) = slot(&dict, x[5]) {
            account.storage.insert(KEY, s);
        }
        let value = if x[9] == "-" { ZERO } else { word(&dict, x[9]) };
        let mut db = StateDb(Reader {
            account: read(x[7], info),
            storage: read(x[8], value),
            events: String::new(),
        });
        let mut entries = vec![];
        let got = load(
            LoadArgs {
                account: &mut account,
                journal: &mut entries,
                access_list: &access(x[6]),
                database: &mut db,
                transaction_id: x[2].parse().unwrap(),
                address: ADDRESS,
            },
            &KEY,
            x[3] == "1",
        );
        assert_eq!((got as u8).to_string(), e[0], "{label} dl");
        assert_eq!(
            account.storage.get(&KEY).copied(),
            slot(&dict, e[1]),
            "{label} slot"
        );
        assert_eq!(entries, journal(&dict, e[2]), "{label} journal");
        let events = if db.0.events.is_empty() {
            "-".to_string()
        } else {
            db.0.events.clone()
        };
        assert_eq!(events, e[3], "{label} state reads");
        count += 1;
    }
    assert_eq!(count, 4200);
}

fn gas_table(x: &[&str]) -> GasTable {
    let n = |k: usize| x[k].parse::<u64>().unwrap();
    GasTable {
        fixed: n(0),
        set: n(1),
        reset: n(2),
        clear_refund: n(3) as i64,
        sentry: n(4),
        cold_gate: n(5),
        cold_surcharge: n(6),
        restore_zero: n(7) as i64,
        restore_nonzero: n(8) as i64,
        host_reserve: n(9),
    }
}

fn outcome_text(r: Result<Status, Fault>) -> String {
    match r {
        Ok(s) => format!("{:02x}", s as u8),
        Err(Fault::CostOverflow) => "panic:cost".into(),
        Err(Fault::RefundNegation | Fault::RefundDeltaAddition) => "panic:refund".into(),
        Err(Fault::RefundAccumulation) => "panic:refund-total".into(),
    }
}

fn interpreter_state(i: &Interpreter) -> Vec<String> {
    vec![
        i.stack.len().to_string(),
        i.gas_remaining.to_string(),
        i.reserve.to_string(),
        (i.host_spent as u64).to_string(),
        (i.refund as u64).to_string(),
    ]
}

#[test]
fn handlers_match_validated_model() {
    let mut count = 0;
    for line in include_str!("journaled-handler.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let (x, e, dict) = split3(line);
        let label = format!("H case {}", x[1]);
        let n: usize = x[5].parse().unwrap();
        let mut stack = vec![[7, 7, 7, 7]; n];
        if n >= 2 {
            stack[n - 1] = word(&dict, x[6]);
            stack[n - 2] = word(&dict, x[7]);
        }
        let mut i = Interpreter {
            address: ADDRESS,
            stack,
            is_static: x[4] == "1",
            spec: x[3].parse().unwrap(),
            gas_remaining: x[22].parse().unwrap(),
            reserve: x[23].parse().unwrap(),
            host_spent: x[24].parse::<u64>().unwrap() as i64,
            refund: x[25].parse::<u64>().unwrap() as i64,
        };
        let p = gas_table(&x[12..22]);
        let (o, cur, new) = (word(&dict, x[8]), word(&dict, x[9]), word(&dict, x[10]));
        let result = match x[11] {
            "2" => StoreResult::Failed {
                kind_bit: o[0] & 1 == 1,
            },
            tag => StoreResult::Stored {
                original: o,
                present: cur,
                new,
                cold: tag == "1",
            },
        };
        let mut call = None;
        let got = execute_with(&mut i, &p, x[26] == "1", |k, v, skip| {
            call = Some((*k, *v, skip));
            result
        });
        assert_eq!(outcome_text(got), e[0], "{label} status");
        if !e[0].starts_with("panic") {
            assert_eq!(interpreter_state(&i), e[1..6], "{label} interpreter");
        }
        match call {
            None => assert_eq!(e[6], "-", "{label} store not called"),
            Some((k, v, skip)) => {
                assert_eq!(
                    (k, v),
                    (word(&dict, x[6]), word(&dict, x[7])),
                    "{label} store key/value"
                );
                assert_eq!((skip as u8).to_string(), e[6], "{label} skip flag");
            }
        }
        count += 1;
    }
    assert_eq!(count, 5200);
}

/// A `CacheDb` whose reader yields one existing account and the case's
/// database word; on the family-A path it must return what `0x5441fe0`'s
/// boundary stub returned.
struct OneAccount {
    value: Word,
    reads: usize,
}

impl StateReader for OneAccount {
    fn read_account(&mut self, _address: &Address) -> Read<AccountInfo> {
        self.reads += 1;
        Read::Found(AccountInfo::not_existing())
    }
    fn read_storage(&mut self, _address: &Address, _key: &Word) -> Read<Word> {
        self.reads += 1;
        Read::Found(self.value)
    }
}

#[test]
fn composed_family_a_path_matches_composed_validated_models() {
    let cases = family_a();
    let mut count = 0;
    for line in include_str!("journaled-composed.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let (x, e, _) = split3(line);
        let case: usize = x[1].parse().unwrap();
        let c = &cases[&case];
        assert!(!c.fn_load);
        let label = format!("C case {case}");
        let n: usize = x[4].parse().unwrap();
        let mut stack = vec![[3, 1, 4, 1]; n];
        if n >= 2 {
            stack[n - 1] = KEY;
            stack[n - 2] = c.new;
        }
        let interpreter = Interpreter {
            address: ADDRESS,
            stack,
            is_static: x[3] == "1",
            spec: x[2].parse().unwrap(),
            gas_remaining: x[5].parse().unwrap(),
            reserve: x[16].parse().unwrap(),
            host_spent: x[17].parse::<u64>().unwrap() as i64,
            refund: x[18].parse::<u64>().unwrap() as i64,
        };
        let p = gas_table(&x[6..16]);
        let mut host = c.host.clone();
        host.reserve_enabled = x[19] == "1";
        // Run once over the boundary stub and once over a cache database.
        let mut i = interpreter.clone();
        let mut db = Fixed {
            value: c.db,
            calls: vec![],
        };
        let got = execute(&mut i, &mut host, &mut db, &p);
        assert_eq!(outcome_text(got), e[0], "{label} status");
        if !e[0].starts_with("panic") {
            assert_eq!(interpreter_state(&i), e[1..6], "{label} interpreter");
        }
        match e[7] {
            "S" => check_store_effects(c, &host, &db.calls, &label),
            "U" => {
                let mut unchanged = c.host.clone();
                unchanged.reserve_enabled = host.reserve_enabled;
                assert_eq!(host, unchanged, "{label} host untouched");
                assert!(db.calls.is_empty());
            }
            other => panic!("{other}"),
        }
        let mut i2 = interpreter.clone();
        let mut host2 = c.host.clone();
        host2.reserve_enabled = host.reserve_enabled;
        let mut cache = CacheDb {
            accounts: BTreeMap::new(),
            reader: OneAccount {
                value: c.db,
                reads: 0,
            },
        };
        let got2 = execute(&mut i2, &mut host2, &mut cache, &p);
        assert_eq!(outcome_text(got2), e[0], "{label} cache status");
        assert_eq!(host2, host, "{label} cache host");
        assert_eq!(
            cache.reader.reads,
            3 * db.calls.len(),
            "{label} basic + storage reads"
        );
        count += 1;
    }
    assert_eq!(count, 1700);
}

/// Scripted reader for the `0x5441fe0` rules.
#[derive(Default)]
struct Script {
    accounts: BTreeMap<Address, Read<AccountInfo>>,
    storage: BTreeMap<Word, Read<Word>>,
    log: Vec<&'static str>,
}

impl StateReader for Script {
    fn read_account(&mut self, address: &Address) -> Read<AccountInfo> {
        self.log.push("account");
        self.accounts.get(address).cloned().unwrap_or(Read::Absent)
    }
    fn read_storage(&mut self, _address: &Address, key: &Word) -> Read<Word> {
        self.log.push("storage");
        self.storage.get(key).cloned().unwrap_or(Read::Absent)
    }
}

const V: Word = [5, 0, 0, 9];
const INFO: AccountInfo = AccountInfo {
    balance: [1, 0, 0, 0],
    code_hash: [0xab; 32],
    nonce: 7,
};

#[test]
fn cache_database_rules_from_0x5441fe0() {
    // Vacant account, account found: basic read, then the storage read repeats the account read.
    let mut db = CacheDb::<Script>::default();
    db.reader.accounts.insert(ADDRESS, Read::Found(INFO));
    db.reader.storage.insert(KEY, Read::Found(V));
    assert_eq!(db.storage(&ADDRESS, &KEY), V);
    assert_eq!(db.reader.log, ["account", "account", "storage"]);
    let cached = &db.accounts[&ADDRESS];
    assert_eq!(
        (cached.info, cached.state),
        (INFO, CacheAccountState::Loaded)
    );
    assert_eq!(cached.storage, BTreeMap::from([(KEY, V)]));
    // Cached slot: no further reads.
    assert_eq!(db.storage(&ADDRESS, &KEY), V);
    assert_eq!(db.reader.log.len(), 3);
    // Cached account, vacant slot, state bit 0 set: folded read then insertion.
    db.reader.storage.insert(OTHER_KEY, Read::Failed);
    assert_eq!(db.storage(&ADDRESS, &OTHER_KEY), ZERO);
    assert_eq!(db.reader.log[3..], ["account", "storage"]);
    assert_eq!(db.accounts[&ADDRESS].storage.get(&OTHER_KEY), Some(&ZERO));
    // A cached zero now hides the database even if it later succeeds.
    db.reader.storage.insert(OTHER_KEY, Read::Found(V));
    assert_eq!(db.storage(&ADDRESS, &OTHER_KEY), ZERO);
    assert_eq!(db.reader.log.len(), 5);
    // State bit 0 clear (0 and 2): zero, no read, no insertion.
    for state in [
        CacheAccountState::NotExisting,
        CacheAccountState::StorageCleared,
    ] {
        db.accounts.get_mut(&ADDRESS).unwrap().state = state;
        let other = [0, 0, 0, 77];
        assert_eq!(db.storage(&ADDRESS, &other), ZERO);
        assert!(!db.accounts[&ADDRESS].storage.contains_key(&other));
        assert_eq!(db.reader.log.len(), 5);
    }
    db.accounts.get_mut(&ADDRESS).unwrap().state = CacheAccountState::Touched;
    db.reader.storage.insert([0, 0, 0, 78], Read::Found(V));
    assert_eq!(db.storage(&ADDRESS, &[0, 0, 0, 78]), V);
    // Vacant account whose read fails or is absent: cached as not existing, no storage read.
    for (address, first) in [([1u8; 20], Read::Failed), ([2u8; 20], Read::Absent)] {
        let mut db = CacheDb::<Script>::default();
        db.reader.accounts.insert(address, first);
        db.reader.storage.insert(KEY, Read::Found(V));
        assert_eq!(db.storage(&address, &KEY), ZERO);
        assert_eq!(db.reader.log, ["account"]);
        let cached = &db.accounts[&address];
        assert_eq!(cached.state, CacheAccountState::NotExisting);
        assert_eq!(cached.info.code_hash, KECCAK_EMPTY);
        assert!(cached.storage.is_empty());
        assert_eq!(db.storage(&address, &KEY), ZERO);
        assert_eq!(db.reader.log.len(), 1);
    }
}

#[test]
fn folding_state_reads_from_0x43c89a0_and_0x43c8f80() {
    for (account, storage, value, log) in [
        (Read::Absent, Read::Found(V), ZERO, vec!["account"]),
        (Read::Failed, Read::Found(V), ZERO, vec!["account"]),
        (
            Read::Found(INFO),
            Read::Found(V),
            V,
            vec!["account", "storage"],
        ),
        (
            Read::Found(INFO),
            Read::Absent,
            ZERO,
            vec!["account", "storage"],
        ),
        (
            Read::Found(INFO),
            Read::Failed,
            ZERO,
            vec!["account", "storage"],
        ),
    ] {
        let mut r = Script::default();
        r.accounts.insert(ADDRESS, account.clone());
        r.storage.insert(KEY, storage);
        assert_eq!(state_storage(&mut r, &ADDRESS, &KEY), value);
        assert_eq!(r.log, log);
        let mut r = Script::default();
        r.accounts.insert(ADDRESS, account.clone());
        let expected = match account {
            Read::Found(info) => Some(info),
            _ => None,
        };
        assert_eq!(state_basic(&mut r, &ADDRESS), expected);
    }
}

fn cold_miss_host(status: u8) -> Host {
    Host {
        accounts: BTreeMap::from([(
            ADDRESS,
            Account {
                status,
                ..Account::default()
            },
        )]),
        transaction_id: 4,
        ..Host::default()
    }
}

#[test]
fn journal_undo_from_0x5be3400_after_a_cold_store() {
    let mut host = cold_miss_host(0x80);
    let mut db = StateDb(Script::default());
    db.0.accounts.insert(ADDRESS, Read::Found(INFO));
    db.0.storage.insert(KEY, Read::Found(V));
    let new = [9, 9, 9, 9];
    let got = store(&mut host, &mut db, &ADDRESS, &KEY, &new, false);
    assert_eq!(
        got,
        StoreResult::Stored {
            original: V,
            present: V,
            new,
            cold: true
        }
    );
    assert_eq!(
        host.journal.iter().map(Entry::tag).collect::<Vec<_>>(),
        [2, 9, 8]
    );
    revert_to(&mut host, 0, 7).unwrap();
    assert!(host.journal.is_empty());
    let account = &host.accounts[&ADDRESS];
    assert_eq!(account.status, 0x80);
    // The loaded slot stays resident: present restored, marked cold again.
    assert_eq!(
        account.storage[&KEY],
        Slot {
            original: V,
            present: V,
            transaction_id: 4,
            cold: 1
        }
    );
    // A second store in the same transaction refreshes original and warms again.
    let got = store(&mut host, &mut db, &ADDRESS, &KEY, &new, false);
    assert!(matches!(got, StoreResult::Stored { cold: true, .. }));
    assert_eq!(db.0.log, ["account", "storage"]);
    // Two changes of one slot: only newest-first undo restores the oldest value.
    let checkpoint = host.journal.len();
    let newer = [8, 8, 8, 8];
    store(&mut host, &mut db, &ADDRESS, &KEY, &newer, false);
    assert_eq!(
        host.journal[checkpoint..],
        [Entry::StorageChanged {
            address: ADDRESS,
            key: KEY,
            had_value: new
        }]
    );
    revert_to(&mut host, 2, 7).unwrap();
    assert_eq!(host.journal.len(), 2);
    assert_eq!(host.accounts[&ADDRESS].storage[&KEY].present, V);
}

#[test]
fn journal_undo_arms_and_faults() {
    let mut host = cold_miss_host(0x04);
    host.accounts.get_mut(&ADDRESS).unwrap().storage.insert(
        KEY,
        Slot {
            original: ZERO,
            present: V,
            transaction_id: 1,
            cold: 0,
        },
    );
    let accounts = &mut host.accounts;
    revert_entry(
        accounts,
        &Entry::StorageChanged {
            address: ADDRESS,
            key: KEY,
            had_value: [1, 2, 3, 4],
        },
        true,
    )
    .unwrap();
    assert_eq!(accounts[&ADDRESS].storage[&KEY].present, [1, 2, 3, 4]);
    revert_entry(
        accounts,
        &Entry::StorageWarmed {
            address: ADDRESS,
            key: KEY,
        },
        true,
    )
    .unwrap();
    assert_eq!(accounts[&ADDRESS].storage[&KEY].cold, 1);
    revert_entry(accounts, &Entry::AccountTouched { address: ADDRESS }, true).unwrap();
    assert_eq!(accounts[&ADDRESS].status, 0);
    // Address 0x03 keeps its touch when the spec flag is set, even if absent.
    let mut p3 = BTreeMap::from([(
        PRECOMPILE3,
        Account {
            status: 0x04,
            ..Account::default()
        },
    )]);
    revert_entry(
        &mut p3,
        &Entry::AccountTouched {
            address: PRECOMPILE3,
        },
        true,
    )
    .unwrap();
    assert_eq!(p3[&PRECOMPILE3].status, 0x04);
    revert_entry(
        &mut p3,
        &Entry::AccountTouched {
            address: PRECOMPILE3,
        },
        false,
    )
    .unwrap();
    assert_eq!(p3[&PRECOMPILE3].status, 0);
    assert_eq!(
        revert_entry(
            &mut BTreeMap::new(),
            &Entry::AccountTouched {
                address: PRECOMPILE3
            },
            true
        ),
        Ok(())
    );
    let mut empty = BTreeMap::new();
    for entry in [
        Entry::AccountTouched { address: ADDRESS },
        Entry::StorageWarmed {
            address: ADDRESS,
            key: KEY,
        },
        Entry::StorageChanged {
            address: ADDRESS,
            key: KEY,
            had_value: ZERO,
        },
    ] {
        assert_eq!(
            revert_entry(&mut empty, &entry, false),
            Err(RevertFault::MissingAccount)
        );
    }
    let mut no_slot = BTreeMap::from([(ADDRESS, Account::default())]);
    assert_eq!(
        revert_entry(
            &mut no_slot,
            &Entry::StorageWarmed {
                address: ADDRESS,
                key: KEY
            },
            false
        ),
        Err(RevertFault::MissingSlot)
    );
    // revert_to below the checkpoint is a no-op; the spec flag is spec >= 3.
    let mut h = cold_miss_host(0x04);
    h.journal.push(Entry::AccountTouched {
        address: PRECOMPILE3,
    });
    h.accounts.insert(
        PRECOMPILE3,
        Account {
            status: 0x04,
            ..Account::default()
        },
    );
    revert_to(&mut h, 1, 2).unwrap();
    assert_eq!(h.journal.len(), 1);
    revert_to(&mut h, 0, 3).unwrap();
    assert_eq!(h.accounts[&PRECOMPILE3].status, 0x04);
    h.journal.push(Entry::AccountTouched {
        address: PRECOMPILE3,
    });
    revert_to(&mut h, 0, 2).unwrap();
    assert_eq!(h.accounts[&PRECOMPILE3].status, 0);
}
