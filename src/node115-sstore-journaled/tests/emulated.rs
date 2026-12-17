//! Replays vectors produced by executing node #115 code with
//! `tools/x86_115.py` (`research/work-items/RE-011-node115-sstore-journaled-db/emulate.py`):
//! the folding reads `0x43c89a0` / `0x43c8f80`, the cache database `0x5441fe0`
//! with its account constructors, the undo arms of `0x5be3400` and the SLOAD
//! handlers `0x2993ff0` / `0x2993bd0`. Every state read and loader call the
//! target code made is replayed in order, with its arguments. A value written
//! `x<hex>` lies outside the pools and a cache call written `fault` touched the
//! null page; the generator writes them only for the patched code of its
//! code-byte controls, so that those controls reach these tests.
use node115_sstore_journaled::*;
use std::collections::{BTreeMap, VecDeque};

fn parse_word(hex: &str) -> Word {
    assert_eq!(hex.len(), 64, "word width");
    let mut w = [0u64; 4];
    for (k, limb) in w.iter_mut().enumerate() {
        let at = 64 - 16 * (k + 1);
        *limb = u64::from_str_radix(&hex[at..at + 16], 16).unwrap();
    }
    w
}

fn parse_bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N, "byte string width");
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The pools every vector file starts with.
#[derive(Default)]
struct Pools {
    addresses: Vec<Address>,
    keys: Vec<Word>,
    words: Vec<Word>,
    hashes: Vec<[u8; 32]>,
    nonces: Vec<u64>,
}

impl Pools {
    /// Reads the pool lines and returns the remaining record lines.
    fn parse(text: &str) -> (Pools, Vec<&str>) {
        let mut p = Pools::default();
        let mut rest = vec![];
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.split(' ').collect();
            let index = |v: usize| assert_eq!(f[1].parse::<usize>().unwrap(), v, "pool order");
            match f[0] {
                "address" => {
                    index(p.addresses.len());
                    p.addresses.push(parse_bytes::<20>(f[2]));
                }
                "key" => {
                    index(p.keys.len());
                    p.keys.push(parse_word(f[2]));
                }
                "word" => {
                    index(p.words.len());
                    p.words.push(parse_word(f[2]));
                }
                "hash" => {
                    index(p.hashes.len());
                    p.hashes.push(parse_bytes::<32>(f[2]));
                }
                "nonce" => {
                    index(p.nonces.len());
                    p.nonces.push(f[2].parse().unwrap());
                }
                _ => rest.push(line),
            }
        }
        assert_eq!(p.hashes[0], KECCAK_EMPTY, "hash 0 is the 0x4585a0 literal");
        (p, rest)
    }

    fn address(&self, s: &str) -> Address {
        self.addresses[s.parse::<usize>().unwrap()]
    }
    fn key(&self, s: &str) -> Word {
        self.keys[s.parse::<usize>().unwrap()]
    }
    /// A pool index, or `x<64 hex digits>` (big-endian) outside the pool.
    fn word(&self, s: &str) -> Word {
        match s.strip_prefix('x') {
            Some(hex) => parse_word(hex),
            None => self.words[s.parse::<usize>().unwrap()],
        }
    }
    /// `<balance>/<code hash>/<nonce>`: pool indexes, or `x<hex>` outside the
    /// pools (the code hash as its 32 bytes, the nonce as a 64-bit number).
    fn info(&self, s: &str) -> AccountInfo {
        let f: Vec<&str> = s.split('/').collect();
        AccountInfo {
            balance: self.word(f[0]),
            code_hash: match f[1].strip_prefix('x') {
                Some(hex) => parse_bytes::<32>(hex),
                None => self.hashes[f[1].parse::<usize>().unwrap()],
            },
            nonce: match f[2].strip_prefix('x') {
                Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
                None => self.nonces[f[2].parse::<usize>().unwrap()],
            },
        }
    }
    /// A scripted raw read result: `M` absent, `E<sub>` error (payload
    /// dropped natively), `F...` found.
    fn account_read(&self, s: &str) -> Read<AccountInfo> {
        match &s[..1] {
            "M" => Read::Absent,
            "E" => Read::Failed,
            "F" => Read::Found(self.info(&s[1..])),
            _ => panic!("account read {s}"),
        }
    }
    fn storage_read(&self, s: &str) -> Read<Word> {
        match &s[..1] {
            "M" => Read::Absent,
            "E" => Read::Failed,
            "F" => Read::Found(self.word(&s[1..])),
            _ => panic!("storage read {s}"),
        }
    }
}

#[derive(Debug)]
enum Expected {
    Account(Address, Read<AccountInfo>),
    Storage(Address, Word, Read<Word>),
}

/// Replays the reads the target code made, in order, checking each call's
/// kind and arguments.
#[derive(Default)]
struct Replay {
    queue: VecDeque<Expected>,
    log: String,
}

impl StateReader for Replay {
    fn read_account(&mut self, address: &Address) -> Read<AccountInfo> {
        self.log.push('A');
        match self.queue.pop_front() {
            Some(Expected::Account(a, r)) => {
                assert_eq!(a, *address, "account read address");
                r
            }
            other => panic!("model read an account, target code made {other:?}"),
        }
    }
    fn read_storage(&mut self, address: &Address, key: &Word) -> Read<Word> {
        self.log.push('S');
        match self.queue.pop_front() {
            Some(Expected::Storage(a, k, r)) => {
                assert_eq!((a, k), (*address, *key), "storage read arguments");
                r
            }
            other => panic!("model read storage, target code made {other:?}"),
        }
    }
}

#[test]
fn folding_reads_match_executed_0x43c89a0_and_0x43c8f80() {
    let (p, lines) = Pools::parse(include_str!("emulated-reads.txt"));
    let (mut storage_cases, mut basic_cases) = (0, 0);
    for line in lines {
        let (input, output) = line.split_once(" | ").unwrap();
        let x: Vec<&str> = input.split(' ').collect();
        let e: Vec<&str> = output.split(' ').collect();
        let (address, key) = (p.address(x[1]), p.key(x[2]));
        let mut r = Replay::default();
        r.queue
            .push_back(Expected::Account(address, p.account_read(x[3])));
        if x[4] != "-" {
            r.queue
                .push_back(Expected::Storage(address, key, p.storage_read(x[4])));
        }
        if x[0] == "S" {
            assert_eq!(
                state_storage(&mut r, &address, &key),
                p.word(e[0]),
                "{line}"
            );
            storage_cases += 1;
        } else {
            let expected = match e[0] {
                "none" => None,
                some => Some(p.info(some.strip_prefix('F').unwrap())),
            };
            assert_eq!(state_basic(&mut r, &address), expected, "{line}");
            basic_cases += 1;
        }
        assert_eq!(r.log, e[1], "{line}: read order");
    }
    assert_eq!((storage_cases, basic_cases), (234, 13));
}

fn cache_state(s: &str) -> CacheAccountState {
    match s {
        "0" => CacheAccountState::NotExisting,
        "1" => CacheAccountState::Touched,
        "2" => CacheAccountState::StorageCleared,
        "3" => CacheAccountState::Loaded,
        _ => panic!("cache state {s}"),
    }
}

/// `<address> <state> <info> <key>=<value>,...|-`
fn cache_account(p: &Pools, f: &[&str]) -> (Address, CacheAccount) {
    let mut storage = BTreeMap::new();
    if f[3] != "-" {
        for pair in f[3].split(',') {
            let (k, v) = pair.split_once('=').unwrap();
            assert!(storage.insert(p.key(k), p.word(v)).is_none());
        }
    }
    (
        p.address(f[0]),
        CacheAccount {
            info: p.info(f[2]),
            state: cache_state(f[1]),
            storage,
        },
    )
}

#[test]
fn cache_database_matches_executed_0x5441fe0() {
    let (p, lines) = Pools::parse(include_str!("emulated-cache.txt"));
    let mut db: Option<CacheDb<Replay>> = None;
    let mut expected_final = BTreeMap::new();
    let (mut cases, mut calls, mut reads) = (0, 0, 0);
    let mut label = String::new();
    for line in lines {
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        let f: Vec<&str> = rest.split(' ').collect();
        match kind {
            "case" => {
                assert!(db.is_none());
                label = line.to_string();
                db = Some(CacheDb {
                    accounts: BTreeMap::new(),
                    reader: Replay::default(),
                });
                expected_final.clear();
            }
            "init" => {
                let (a, account) = cache_account(&p, &f);
                assert!(db.as_mut().unwrap().accounts.insert(a, account).is_none());
            }
            "call" => {
                assert_ne!(
                    f[2], "fault",
                    "{label}: {line}: the target code touched the null page; the model returns a value"
                );
                let db = db.as_mut().unwrap();
                let (address, key) = (p.address(f[0]), p.key(f[1]));
                if f[3] != "-" {
                    for read in f[3].split(',') {
                        let (what, result) = read.split_once('=').unwrap();
                        let expected = match &what[..1] {
                            "A" => Expected::Account(p.address(&what[1..]), p.account_read(result)),
                            "S" => {
                                let (a, k) = what[1..].split_once('/').unwrap();
                                Expected::Storage(p.address(a), p.key(k), p.storage_read(result))
                            }
                            _ => panic!("{read}"),
                        };
                        db.reader.queue.push_back(expected);
                        reads += 1;
                    }
                }
                assert_eq!(db.storage(&address, &key), p.word(f[2]), "{label}: {line}");
                assert!(
                    db.reader.queue.is_empty(),
                    "{label}: {line}: model skipped target reads {:?}",
                    db.reader.queue
                );
                calls += 1;
            }
            "final" => {
                let (a, account) = cache_account(&p, &f);
                assert!(expected_final.insert(a, account).is_none());
            }
            "end" => {
                let db = db.take().unwrap();
                assert_eq!(db.accounts, expected_final, "{label}: final cache");
                cases += 1;
            }
            _ => panic!("record {line}"),
        }
    }
    assert!(db.is_none());
    assert_eq!((cases, calls, reads), (1580, 3475, 3365));
}

/// `<address> <status> <key>=<original>/<present>/<txid>/<cold>,...|-`
fn evm_account(p: &Pools, f: &[&str]) -> (Address, Account) {
    let mut storage = BTreeMap::new();
    if f[2] != "-" {
        for pair in f[2].split(',') {
            let (k, v) = pair.split_once('=').unwrap();
            let s: Vec<&str> = v.split('/').collect();
            let slot = Slot {
                original: p.word(s[0]),
                present: p.word(s[1]),
                transaction_id: s[2].parse().unwrap(),
                cold: s[3].parse().unwrap(),
            };
            assert!(storage.insert(p.key(k), slot).is_none());
        }
    }
    (
        p.address(f[0]),
        Account {
            status: f[1].parse().unwrap(),
            storage,
            ..Account::default()
        },
    )
}

/// Native panic Locations of the arms (`entry.rs`, line:column).
fn panic_location(entry: &Entry, fault: RevertFault) -> &'static str {
    match (entry.tag(), fault) {
        (2, RevertFault::MissingAccount) => "326:41",
        (9, RevertFault::MissingAccount) => "395:22",
        (9, RevertFault::MissingSlot) => "398:22",
        (8, RevertFault::MissingAccount) => "408:22",
        (8, RevertFault::MissingSlot) => "411:22",
        other => panic!("no native arm for {other:?}"),
    }
}

#[test]
fn undo_arms_match_executed_0x5be3400() {
    let (p, lines) = Pools::parse(include_str!("emulated-undo.txt"));
    let mut case: Option<(String, Entry, bool)> = None;
    let (mut init, mut fin) = (BTreeMap::new(), BTreeMap::new());
    let mut outcome = String::new();
    let mut tally = BTreeMap::new();
    for line in lines {
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        let f: Vec<&str> = rest.split(' ').collect();
        match kind {
            "case" => {
                let address = p.address(f[3]);
                let key = p.key(f[4]);
                let entry = match f[2] {
                    "2" => Entry::AccountTouched { address },
                    "8" => Entry::StorageChanged {
                        address,
                        key,
                        had_value: p.word(f[5]),
                    },
                    "9" => Entry::StorageWarmed { address, key },
                    t => panic!("tag {t}"),
                };
                // The arm tests the whole flag byte (`test cl, cl`).
                case = Some((line.to_string(), entry, f[1] != "0"));
                init.clear();
                fin.clear();
            }
            "init" => {
                let (a, account) = evm_account(&p, &f);
                assert!(init.insert(a, account).is_none());
            }
            "outcome" => outcome = f[0].to_string(),
            "final" => {
                let (a, account) = evm_account(&p, &f);
                assert!(fin.insert(a, account).is_none());
            }
            "end" => {
                let (label, entry, flag) = case.take().unwrap();
                let mut accounts = init.clone();
                let got = revert_entry(&mut accounts, &entry, flag);
                match (got, outcome.strip_prefix("panic:")) {
                    (Ok(()), None) => assert_eq!(accounts, fin, "{label}: state after undo"),
                    (Err(fault), Some(location)) => {
                        assert_eq!(panic_location(&entry, fault), location, "{label}");
                        assert_eq!(accounts, init, "{label}: a faulting arm writes nothing");
                        assert_eq!(fin, init, "{label}: native panic wrote nothing");
                    }
                    (got, _) => panic!("{label}: model {got:?}, target {outcome}"),
                }
                *tally.entry((entry.tag(), outcome.clone())).or_insert(0) += 1;
            }
            _ => panic!("record {line}"),
        }
    }
    assert!(case.is_none());
    assert_eq!(tally.values().sum::<usize>(), 1580);
}

fn gate_table(cold_gate: u64) -> GasTable {
    GasTable {
        fixed: 0,
        set: 0,
        reset: 0,
        clear_refund: 0,
        sentry: 0,
        cold_gate,
        cold_surcharge: 0,
        restore_zero: 0,
        restore_nonzero: 0,
        host_reserve: 0,
    }
}

/// `k<key>`, `w<word>` or `x<hex>`.
fn stack_word(p: &Pools, s: &str) -> Word {
    match &s[..1] {
        "k" => p.key(&s[1..]),
        "w" => p.word(&s[1..]),
        "x" => parse_word(&s[1..]),
        _ => panic!("stack word {s}"),
    }
}

/// SLOAD handlers executed with their loader stubbed: the account lookup runs
/// over real hashbrown images (absent, present, near-miss and second-group
/// cases), and the loader byte and slot value are scripted.
#[test]
fn sload_handlers_match_executed_0x2993ff0_and_0x2993bd0() {
    let (p, lines) = Pools::parse(include_str!("emulated-sload.txt"));
    let mut tally = BTreeMap::new();
    for line in lines {
        let (x, e) = line.split_once(" | ").unwrap();
        let x: Vec<&str> = x.split(' ').collect();
        let e: Vec<&str> = e.split(' ').collect();
        let label = format!("SLOAD case {} table {}", x[0], x[1]);
        let address = p.address(x[6]);
        let members: Vec<Address> = match x[7] {
            "-" => vec![],
            list => list.split(',').map(|s| p.address(s)).collect(),
        };
        let depth: usize = x[8].parse().unwrap();
        let mut stack = vec![[0xa5a5_a5a5_a5a5_a5a5; 4]; depth.saturating_sub(1)];
        let key = (depth > 0).then(|| p.key(x[9]));
        stack.extend(key);
        let mut i = Interpreter {
            address,
            stack,
            is_static: false,
            spec: x[2].parse().unwrap(),
            gas_remaining: x[3].parse().unwrap(),
            reserve: 0,
            host_spent: 0,
            refund: 0,
        };
        let call = (x[10] != "-").then(|| {
            let f: Vec<&str> = x[10].split(':').collect();
            let load = match f[1] {
                "0" => Load::Warm,
                "1" => Load::Cold,
                "2" => Load::Skipped,
                other => panic!("loader byte {other}"),
            };
            (f[0] == "1", load, p.word(f[2]))
        });
        let mut calls = 0;
        let status = sload_with(&mut i, &gate_table(x[4].parse().unwrap()), |k, skip| {
            if !members.contains(&address) {
                return None;
            }
            calls += 1;
            let (want_skip, load, value) = call.expect("the target called its loader");
            assert_eq!((Some(*k), skip), (key, want_skip), "{label} key and skip");
            Some((load, value))
        });
        assert_eq!(calls, usize::from(call.is_some()), "{label} loader calls");
        assert_eq!(format!("{:02x}", status as u8), e[0], "{label} status");
        assert_eq!(i.gas_remaining.to_string(), e[1], "{label} gas");
        assert_eq!(i.stack.len(), depth, "{label} depth");
        if depth > 0 {
            assert_eq!(i.stack[depth - 1], stack_word(&p, e[2]), "{label} top");
        }
        *tally
            .entry((x[1].to_string(), e[0].to_string()))
            .or_insert(0) += 1;
    }
    assert_eq!(tally.values().sum::<usize>(), 3000);
    for table in ["A", "B"] {
        for status in ["00", "20", "2c", "36"] {
            assert!(
                tally.contains_key(&(table.to_string(), status.to_string())),
                "{table} {status}"
            );
        }
    }
}

/// Database behind the full model: records every read and answers with the
/// value the target's scripted loader returned for a cold miss.
struct ScriptedDb {
    value: Option<Word>,
    reads: Vec<(Address, Word)>,
}

impl StorageDatabase for ScriptedDb {
    fn storage(&mut self, address: &Address, key: &Word) -> Word {
        self.reads.push((*address, *key));
        self.value.unwrap_or_default()
    }
}

/// The same executed cases through the full model `sload`, which performs the
/// account lookup itself over a host whose account map holds exactly the
/// members the target's map at `+0x338` held. Cases without a loader call (the
/// target found no account, or the stack was empty) need no scripting: the host
/// and database must stay untouched. For a loader call the host is given the
/// state that makes the loader model return the scripted byte: a warm resident
/// slot for 0, a cold miss with skip clear (one database read) for 1 and a cold
/// miss with skip set for 2. The 100 scripted results the native loaders cannot
/// return (byte 2 without skip, byte 1 with skip) are counted, not replayed.
#[test]
fn sload_over_executed_host_maps_matches_0x2993ff0_and_0x2993bd0() {
    let (p, lines) = Pools::parse(include_str!("emulated-sload.txt"));
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    for line in lines {
        let (x, e) = line.split_once(" | ").unwrap();
        let x: Vec<&str> = x.split(' ').collect();
        let e: Vec<&str> = e.split(' ').collect();
        let label = format!("full SLOAD case {} table {}", x[0], x[1]);
        let address = p.address(x[6]);
        let transaction_id: u32 = x[5].parse().unwrap();
        let mut host = Host {
            transaction_id,
            ..Host::default()
        };
        if x[7] != "-" {
            for s in x[7].split(',') {
                host.accounts.insert(p.address(s), Account::default());
            }
        }
        let depth: usize = x[8].parse().unwrap();
        let mut stack = vec![[0xa5a5_a5a5_a5a5_a5a5; 4]; depth.saturating_sub(1)];
        let key = (depth > 0).then(|| p.key(x[9]));
        stack.extend(key);
        let mut db = ScriptedDb {
            value: None,
            reads: vec![],
        };
        let mut expected = host.clone();
        let class = if x[10] == "-" {
            if depth == 0 {
                "empty stack, no loader call"
            } else {
                assert!(!host.accounts.contains_key(&address), "{label} member");
                "account absent, no loader call"
            }
        } else {
            let f: Vec<&str> = x[10].split(':').collect();
            let (skip, value) = (f[0] == "1", p.word(f[2]));
            let key = key.expect("a loader call has a key");
            let account = host
                .accounts
                .get_mut(&address)
                .expect("the target called its loader for a member");
            match (f[1], skip) {
                ("0", _) => {
                    let slot = Slot {
                        original: value.map(|limb| !limb),
                        present: value,
                        transaction_id,
                        cold: 0,
                    };
                    account.storage.insert(key, slot);
                    expected = host.clone();
                    "warm slot"
                }
                ("1", false) => {
                    db.value = Some(value);
                    let slot = Slot {
                        original: value,
                        present: value,
                        transaction_id,
                        cold: 0,
                    };
                    let after = expected.accounts.get_mut(&address).unwrap();
                    after.storage.insert(key, slot);
                    expected.journal.push(Entry::StorageWarmed { address, key });
                    "cold miss"
                }
                ("2", true) => "skipped cold miss",
                _ => {
                    *tally
                        .entry("outside the native loader contract")
                        .or_insert(0) += 1;
                    continue;
                }
            }
        };
        let mut i = Interpreter {
            address,
            stack,
            is_static: false,
            spec: x[2].parse().unwrap(),
            gas_remaining: x[3].parse().unwrap(),
            reserve: 0,
            host_spent: 0,
            refund: 0,
        };
        let want_reads: Vec<(Address, Word)> = db
            .value
            .map(|_| (address, key.unwrap()))
            .into_iter()
            .collect();
        let status = sload(
            &mut i,
            &mut host,
            &mut db,
            &gate_table(x[4].parse().unwrap()),
        );
        assert_eq!(format!("{:02x}", status as u8), e[0], "{label} status");
        assert_eq!(i.gas_remaining.to_string(), e[1], "{label} gas");
        assert_eq!(i.stack.len(), depth, "{label} depth");
        if depth > 0 {
            assert_eq!(i.stack[depth - 1], stack_word(&p, e[2]), "{label} top");
        }
        assert_eq!(db.reads, want_reads, "{label} database reads");
        assert_eq!(host, expected, "{label} host after the load");
        *tally.entry(class).or_insert(0) += 1;
    }
    let count = |class: &str| tally.get(class).copied().unwrap_or(0);
    assert_eq!(count("account absent, no loader call"), 852);
    assert_eq!(count("empty stack, no loader call"), 391);
    assert_eq!(count("outside the native loader contract"), 100);
    assert_eq!(tally.values().sum::<usize>(), 3000);
}
