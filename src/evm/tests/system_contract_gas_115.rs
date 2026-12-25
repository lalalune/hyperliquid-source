//! The three system contracts against node #115: `research/work-items/RE-011-i3918-system-contract-gas` ran every call
//! with the code that the target embeds. `src/evm` has code of its own, so outcome, gas, refund, output, logs and
//! changed slots must agree, not the bytes.

use std::collections::BTreeMap;

use evm::{
    install_system_contracts, keccak256, AccessListItem, BlockExecutor, EvmAccountRecord, EvmBlockKind, EvmStateAdapter,
    ExecutorConfig, ExitKind, HyperEvmBlockEnv, HyperEvmPrecompiles, HyperEvmSpecId, Transaction, TxKind, U256,
};

const CALLS: &str = include_str!("../../../research/work-items/RE-011-i3918-system-contract-gas/calls.txt");
const A: [u8; 20] = [0xa1; 20];
const B: [u8; 20] = [0xb2; 20];
const C: [u8; 20] = [0xc3; 20];
const WRAPPED: [u8; 20] = [0x55; 20];

fn bytes(s: &str) -> Vec<u8> {
    let s = if s == "-" { "" } else { s };
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() { "-".to_string() } else { b.iter().map(|x| format!("{x:02x}")).collect() }
}

fn word(address: [u8; 20]) -> [u8; 32] {
    let mut out = [0; 32];
    out[12..].copy_from_slice(&address);
    out
}

fn small(v: u64) -> [u8; 32] {
    U256::from_u64(v).to_be_bytes()
}

fn balance(owner: [u8; 20]) -> [u8; 32] {
    keccak256(&[word(owner), small(3)].concat())
}

fn allowance(owner: [u8; 20], spender: [u8; 20]) -> [u8; 32] {
    keccak256(&[word(spender), keccak256(&[word(owner), small(4)].concat())].concat())
}

/// A holds 1,000 and has 1 HYPE; B holds 2,000 and lets A spend 500; C holds 10 and lets A spend without limit. The
/// contracts of `callers` hold 100 each and may spend 500 of B.
fn state(callers: &[([u8; 20], Vec<u8>)]) -> EvmStateAdapter {
    let mut state = EvmStateAdapter::new();
    state.set_account(A, EvmAccountRecord { nonce: 0, balance: 10u128.pow(18), code_hash: [0; 32] });
    state.set_account(WRAPPED, EvmAccountRecord { nonce: 1, balance: 3010 + 100 * callers.len() as u128, code_hash: [0; 32] });
    install_system_contracts(&mut state);
    for (slot, value) in [
        (balance(A), small(1000)),
        (balance(B), small(2000)),
        (balance(C), small(10)),
        (allowance(B, A), small(500)),
        (allowance(C, A), [0xff; 32]),
    ] {
        state.sstore(WRAPPED, slot, value);
    }
    for (who, code) in callers {
        let code_hash = keccak256(code);
        state.insert_code(code_hash, code.clone());
        state.set_account(*who, EvmAccountRecord { nonce: 1, balance: 1000, code_hash });
        state.sstore(WRAPPED, balance(*who), small(100));
        state.sstore(WRAPPED, allowance(B, *who), small(500));
    }
    state.end_transaction();
    state
}

fn slots(state: &EvmStateAdapter) -> BTreeMap<([u8; 20], [u8; 32]), [u8; 32]> {
    state.storage().filter(|(_, v)| **v != [0; 32]).map(|(key, v)| (*key, *v)).collect()
}

fn number(word: [u8; 32]) -> String {
    let text = hex(&word);
    let text = text.trim_start_matches('0');
    if text.is_empty() { "0".to_string() } else { text.to_string() }
}

fn run(f: &[&str], callers: &[([u8; 20], Vec<u8>)]) -> String {
    let mut state = state(callers);
    let before = slots(&state);
    let env = HyperEvmBlockEnv::build(
        100, 1_775_000_000, EvmBlockKind::Small, 100_000_000, HyperEvmSpecId::NODE_115, 0, 0, 0,
    );
    let mut precompiles = HyperEvmPrecompiles { spec: env.spec_id, read_provider: None };
    let warm = precompiles.warm_addresses();
    let price = |v| U256::from_u64(v);
    let tx = Transaction {
        max_fee_per_gas: price(300_000_000),
        max_priority_fee_per_gas: price(100_000_000),
        access_list: if f[0].starts_with("warm-") {
            vec![AccessListItem { address: WRAPPED, slots: vec![allowance(A, B)] }]
        } else {
            Vec::new()
        },
        ..Transaction::legacy(
            A,
            TxKind::Call([u8::from_str_radix(f[1], 16).unwrap(); 20]),
            0,
            U256::from_u128(f[2].parse().unwrap()),
            bytes(f[4]),
            f[3].parse().unwrap(),
            price(300_000_000),
        )
    };
    let mut executor = BlockExecutor::new(&mut state, env, ExecutorConfig::default());
    let r = executor.transact(&tx, &mut precompiles, &warm).unwrap();
    let kind = match r.exit {
        ExitKind::Success => "success",
        ExitKind::Revert => "revert",
        ExitKind::Halt(_) => "halt",
    };
    let logs: Vec<String> = r
        .logs
        .iter()
        .map(|log| {
            let topics: Vec<_> = log.topics.iter().map(|t| hex(t)).collect();
            let topics = if topics.is_empty() { "-".to_string() } else { topics.join(":") };
            format!("{:02x},{topics},{}", log.address[0], hex(&log.data))
        })
        .collect();
    let after = slots(&state);
    let mut keys: Vec<_> = before.keys().chain(after.keys()).copied().collect();
    keys.sort();
    keys.dedup();
    let changed: Vec<_> = keys
        .iter()
        .filter(|k| before.get(*k) != after.get(*k))
        .map(|k| format!("{:02x},{}={}", k.0[0], number(k.1), number(after.get(k).copied().unwrap_or_default())))
        .collect();
    let or_dash = |v: Vec<String>| if v.is_empty() { "-".to_string() } else { v.join(";") };
    format!(
        "{} {} {} {} {} {}",
        kind, r.gas_used + r.gas_refunded, r.gas_refunded, hex(&r.output), or_dash(logs), or_dash(changed)
    )
}

/// The three accounts after the installer of #115 (`0x434d2c0`), for accounts that were there before and for new ones.
fn installed(f: &[&str]) -> String {
    let who = [u8::from_str_radix(f[1], 16).unwrap(); 20];
    let mut state = EvmStateAdapter::new();
    let (nonce, balance) = (f[2].parse().unwrap(), f[3].parse().unwrap());
    if (nonce, balance) != (0, 0) {
        state.set_account(who, EvmAccountRecord { nonce, balance, code_hash: [0; 32] });
    }
    install_system_contracts(&mut state);
    let account = state.account(&who).unwrap();
    let slots: Vec<_> = slots(&state)
        .iter()
        .filter(|(k, _)| k.0 == who)
        .map(|(k, v)| format!("{}={}", number(k.1), number(*v)))
        .collect();
    let slots = if slots.is_empty() { "-".to_string() } else { slots.join(";") };
    format!("{} {} {slots}", account.nonce, account.balance)
}

#[test]
fn system_contract_calls_match_115() {
    let mut failures = Vec::new();
    let (mut calls, mut installs, mut callers) = (0, 0, Vec::new());
    for line in CALLS.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let (have, want, name) = match f[0] {
            "code" => {
                callers.push(([u8::from_str_radix(f[1], 16).unwrap(); 20], bytes(f[2])));
                continue;
            }
            "installed" => {
                installs += 1;
                (installed(&f), f[4..].join(" "), line)
            }
            name => {
                calls += 1;
                (run(&f, &callers), f[5..].join(" "), name)
            }
        };
        if have != want {
            failures.push(format!("{name} gas {}\n  {have}\n  {want}", f[3]));
        }
    }
    assert!(failures.is_empty(), "{} of {calls} differ\n{}", failures.len(), failures.join("\n"));
    assert_eq!((calls, installs), (708, 9));
}
