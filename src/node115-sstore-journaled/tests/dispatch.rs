//! Replays vectors produced by executing node #115 code with
//! `tools/x86_115.py` (`research/work-items/RE-011-node115-dispatch-static-gas/emulate.py`):
//! the static-price part of the instruction-table builders of drivers
//! `0x2962aa0` (A) and `0x29a1290` (B) for every spec byte, and dispatch loops
//! `0x22d9070` (A) and `0x29a3390` (B) with the halt routine `0x432cd90`, each
//! over a table its driver built.
use node115_sstore_journaled::*;
use std::collections::{BTreeMap, VecDeque};

fn records(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.starts_with('#'))
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap())
        .collect()
}

fn interpreter(spec: u8, gas: u64) -> Interpreter {
    Interpreter {
        address: [0x5a; 20],
        stack: vec![],
        is_static: false,
        spec,
        gas_remaining: gas,
        reserve: 0,
        host_spent: 0,
        refund: 0,
    }
}

#[test]
fn static_prices_match_executed_table_builders() {
    let mut tables: Vec<Vec<u16>> = vec![];
    let mut specs = 0;
    for line in records(include_str!("dispatch-tables.txt")) {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "table" => {
                assert_eq!(f[1].parse::<usize>().unwrap(), tables.len(), "table order");
                let prices: Vec<u16> = f[2].split(',').map(|v| v.parse().unwrap()).collect();
                assert_eq!(prices.len(), 256, "one price per opcode");
                tables.push(prices);
            }
            "spec" => {
                let spec: u8 = f[1].parse().unwrap();
                assert_eq!(usize::from(spec), specs, "spec order");
                for (driver, id) in [("A", f[2]), ("B", f[3])] {
                    let table = &tables[id.parse::<usize>().unwrap()];
                    for opcode in 0..=255u8 {
                        assert_eq!(
                            static_gas(spec, opcode),
                            table[usize::from(opcode)],
                            "driver {driver} spec {spec} opcode {opcode:#04x}"
                        );
                    }
                }
                specs += 1;
            }
            other => panic!("record {other}"),
        }
    }
    assert_eq!(specs, 256);
    assert_eq!(tables.len(), 4, "four price sets");
}

/// Each case runs one loop over a code string with scripted handler statuses;
/// every handler call the target made is replayed in order with the opcode and
/// the gas word it saw, then the status, the gas word after the halt routine,
/// the number of fetched opcodes and (loop A) the step counter are compared.
#[test]
fn dispatch_loops_match_executed_0x22d9070_and_0x29a3390() {
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for line in records(include_str!("dispatch-loops.txt")) {
        let (x, e) = line.split_once(" | ").unwrap();
        let x: Vec<&str> = x.split(' ').collect();
        let e: Vec<&str> = e.split(' ').collect();
        let label = format!("dispatch case {} loop {}", x[0], x[1]);
        let mut i = interpreter(x[2].parse().unwrap(), x[3].parse().unwrap());
        let code = hex_bytes(x[6]);
        let mut script: VecDeque<u8> = x[7]
            .split(',')
            .map(|s| u8::from_str_radix(s, 16).unwrap())
            .collect();
        let mut calls: VecDeque<(u8, u64)> = match e[0] {
            "-" => VecDeque::new(),
            list => list
                .split(';')
                .map(|c| {
                    let (op, gas) = c.split_once(':').unwrap();
                    (u8::from_str_radix(op, 16).unwrap(), gas.parse().unwrap())
                })
                .collect(),
        };
        let made = calls.len();
        let mut pc = 0;
        let handler = |i: &mut Interpreter, op: u8| {
            let (want_op, want_gas) = calls.pop_front().expect("the target called this handler");
            assert_eq!(
                (op, i.gas_remaining),
                (want_op, want_gas),
                "{label} handler call"
            );
            script.pop_front().expect("a scripted status")
        };
        let status = match x[1] {
            "A" => {
                let mut timer = Timer {
                    counter: x[5].parse().unwrap(),
                    expired: x[4] == "1",
                };
                let clock = || -> bool { panic!("the vectors stay clear of the clock read") };
                let status = dispatch_timed(&mut i, &code, &mut pc, &mut timer, clock, handler);
                assert_eq!(timer.counter.to_string(), e[4], "{label} counter");
                status
            }
            "B" => dispatch(&mut i, &code, &mut pc, handler),
            other => panic!("loop {other}"),
        };
        assert!(calls.is_empty(), "{label} every handler call replayed");
        assert_eq!(format!("{status:02x}"), e[1], "{label} status");
        assert_eq!(i.gas_remaining.to_string(), e[2], "{label} gas");
        assert_eq!(pc.to_string(), e[3], "{label} fetched");
        let class = if pc == 0 {
            "timeout"
        } else if pc > made {
            "static charge borrow"
        } else if status == OUT_OF_GAS {
            "handler out of gas"
        } else {
            "handler status"
        };
        *tally.entry(format!("{} {class}", x[1])).or_insert(0) += 1;
    }
    assert_eq!(tally.values().sum::<usize>(), 3000);
    for class in [
        "A timeout",
        "A static charge borrow",
        "A handler out of gas",
        "A handler status",
        "B static charge borrow",
        "B handler out of gas",
        "B handler status",
    ] {
        assert!(tally.contains_key(class), "{class}");
    }
}

/// Database that must not be read.
struct NoReads;

impl StorageDatabase for NoReads {
    fn storage(&mut self, _: &Address, _: &Word) -> Word {
        panic!("no database read expected")
    }
}

fn params(cold_gate: u64, fixed: u64) -> GasTable {
    GasTable {
        fixed,
        set: 20000,
        reset: 2900,
        clear_refund: 4800,
        sentry: 2300,
        cold_gate,
        cold_surcharge: 2100,
        restore_zero: 19900,
        restore_nonzero: 2800,
        host_reserve: 0,
    }
}

const KEY: Word = [7, 0, 0, 0];

fn warm_host(spec_txid: u32, present: Word) -> Host {
    let mut host = Host {
        transaction_id: spec_txid,
        ..Host::default()
    };
    let account = host.accounts.entry([0x5a; 20]).or_default();
    account.storage.insert(
        KEY,
        Slot {
            original: present,
            present,
            transaction_id: spec_txid,
            cold: 0,
        },
    );
    host
}

/// SLOAD and SSTORE as dispatched: the static price comes first, a borrow
/// never reaches the handler, and every out-of-gas halt zeroes the gas word
/// (the handlers themselves leave it unchanged on their own 0x20 exits).
#[test]
fn sload_and_sstore_steps_charge_the_static_price_first() {
    let value: Word = [9, 8, 7, 6];
    for (spec, price) in [
        (0u8, 50u64),
        (1, 50),
        (2, 200),
        (5, 200),
        (6, 800),
        (7, 100),
        (0xff, 100),
    ] {
        // Warm slot: the static price is the whole SLOAD cost.
        let mut host = warm_host(3, value);
        let mut i = interpreter(spec, price + 5);
        i.stack.push(KEY);
        assert_eq!(
            sload_step(&mut i, &mut host, &mut NoReads, &params(2100, 0)),
            0
        );
        assert_eq!(
            (i.gas_remaining, i.stack.clone()),
            (5, vec![value]),
            "spec {spec}"
        );
        // One gas short: the handler is not called and the gas is spent.
        let before = warm_host(3, value);
        let mut host = before.clone();
        let mut i = interpreter(spec, price - 1);
        i.stack.push(KEY);
        assert_eq!(
            sload_step(&mut i, &mut host, &mut NoReads, &params(2100, 0)),
            OUT_OF_GAS
        );
        assert_eq!(
            (i.gas_remaining, i.stack.clone()),
            (0, vec![KEY]),
            "spec {spec}"
        );
        assert_eq!(host, before, "spec {spec}: no load");
    }
    // From spec 7 a cold miss after the static price: skip below the cold
    // price, then the handler's 0x20 is turned into an empty gas word.
    let mut host = Host::default();
    host.accounts.insert([0x5a; 20], Account::default());
    let mut i = interpreter(7, 100 + 2099);
    i.stack.push(KEY);
    assert_eq!(
        sload_step(&mut i, &mut host, &mut NoReads, &params(2100, 0)),
        OUT_OF_GAS
    );
    assert_eq!(i.gas_remaining, 0);
    // SSTORE: no static price; the handler's fixed charge decides. An unchanged
    // warm slot then costs reset (2900) before spec 6 and nothing from spec 6.
    for (spec, enough) in [
        (0u8, 2400 + 2900 + 1),
        (6, 2400 + 2300 + 1),
        (7, 2400 + 2300 + 1),
        (0xff, 2400 + 2300 + 1),
    ] {
        let mut host = warm_host(1, value);
        let mut i = interpreter(spec, 2399);
        i.stack.extend([value, KEY]);
        let status = sstore_step(&mut i, &mut host, &mut NoReads, &params(2100, 2400)).unwrap();
        assert_eq!((status, i.gas_remaining), (OUT_OF_GAS, 0), "spec {spec}");
        let mut i = interpreter(spec, enough);
        i.stack.extend([value, KEY]);
        let status = sstore_step(&mut i, &mut host, &mut NoReads, &params(2100, 2400)).unwrap();
        let left = if spec < 6 { 1 } else { 2301 };
        assert_eq!((status, i.gas_remaining), (0, left), "spec {spec}");
    }
}
