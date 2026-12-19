//! Runs the node #115 interpretations of the block builders' log scan
//! (research/work-items/RE-011-i3918-builder-log-scan/cases.tsv, three builders) end to end through
//! `build_evm_block_and_apply_l1_effects`: each interpreted transaction becomes an EVM transaction that
//! makes the same contracts emit the same logs and then succeeds, reverts or halts. The block's L1
//! effects must equal the deposits and CoreWriter elements #115 pushes, deposits first.
use std::collections::{BTreeMap, BTreeSet};

use evm::core_writer_gate::CoreWriterUserState;
use evm::{
    build_evm_block_and_apply_l1_effects, keccak256, Address, EvmAccountRecord, EvmBlockKind,
    EvmStateAdapter, ExecutorConfig, ExitKind, HyperEvmBlockEnv, HyperEvmSpecId, L1Effect,
    L1EffectSink, Transaction, TxKind, U256,
};

const ALICE: Address = [0xa1; 20];
const BOB: Address = [0xb0; 20];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// The token map and HYPE token the interpreted blocks use (emulate.py TOKEN_MAP, HYPE_TOKEN).
const TOKEN_A: Address = [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x01];
const TOKEN_B: Address = [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x02];
const HYPE_TOKEN: u64 = 150;

struct Refusals(BTreeSet<(Address, String)>);

impl CoreWriterUserState for Refusals {
    fn is_multi_sig(&self, user: &Address) -> bool {
        self.0.contains(&(*user, "multisig".to_string()))
    }
    fn has_user_state(&self, user: &Address) -> bool {
        !self.0.contains(&(*user, "unknown".to_string()))
    }
    fn is_vault(&self, user: &Address) -> bool {
        self.0.contains(&(*user, "vault".to_string()))
    }
}

/// The Core receiver of the interpreted blocks: token map, HYPE token and user maps.
struct Exchange {
    effects: Vec<L1Effect>,
    users: Refusals,
}

impl L1EffectSink for Exchange {
    fn apply(&mut self, effect: &L1Effect) {
        self.effects.push(effect.clone());
    }
    fn hype_token(&self) -> Option<u64> {
        Some(HYPE_TOKEN)
    }
    fn deposit_token(&self, contract: &Address) -> Option<(u64, i8)> {
        match *contract {
            TOKEN_A => Some((7, 0)),
            TOKEN_B => Some((9, 2)),
            _ => None,
        }
    }
    fn core_writer_users(&self) -> Option<&dyn CoreWriterUserState> {
        Some(&self.users)
    }
}

/// Runtime code that emits one log from its calldata `n ‖ topic[0..n] ‖ data` (`n` in `0..=4`).
fn emitter() -> Vec<u8> {
    // CALLDATACOPY(0, 0, CALLDATASIZE); n = MLOAD(0)
    let mut out = vec![0x36, 0x60, 0x00, 0x60, 0x00, 0x37, 0x60, 0x00, 0x51];
    // Arm k: JUMPDEST POP, k topic loads, size, offset, LOGk, STOP.
    let body_len = |k: usize| 2 + 3 * k + 4 + 2 + 1 + 1;
    let mut at = out.len() + 5 * 7 + 1;
    let mut arms = Vec::new();
    for k in 0..=4usize {
        arms.push(at);
        at += body_len(k);
    }
    for (k, &dest) in arms.iter().enumerate() {
        out.extend([0x80, 0x60, k as u8, 0x14, 0x60, dest as u8, 0x57]); // DUP1 PUSH1 k EQ PUSH1 arm JUMPI
    }
    out.push(0xfe);
    for (k, &dest) in arms.iter().enumerate() {
        assert_eq!(out.len(), dest);
        out.extend([0x5b, 0x50]);
        for i in (0..k).rev() {
            out.extend([0x60, (32 * (i + 1)) as u8, 0x51]); // MLOAD(32 (i + 1))
        }
        let off = (32 * (k + 1)) as u8;
        out.extend([0x60, off, 0x36, 0x03]); // CALLDATASIZE - off
        out.extend([0x60, off]);
        out.push(0xa0 + k as u8);
        out.push(0x00);
    }
    assert_eq!(out.len(), at);
    out
}

struct TxLog {
    address: Address,
    topics: Vec<[u8; 32]>,
    data: Vec<u8>,
}

/// Runtime code that calls the emitter at each log's address, then stops, reverts or halts.
fn dispatcher(logs: &[TxLog], status: &str) -> Vec<u8> {
    let mut code = Vec::new();
    for log in logs {
        let mut call = U256::from_u64(log.topics.len() as u64).to_be_bytes().to_vec();
        for t in &log.topics {
            call.extend(t);
        }
        call.extend(&log.data);
        for (i, chunk) in call.chunks(32).enumerate() {
            let mut word = [0u8; 32];
            word[..chunk.len()].copy_from_slice(chunk);
            code.push(0x7f); // PUSH32 word
            code.extend(word);
            code.push(0x61); // PUSH2 offset
            code.extend(((32 * i) as u16).to_be_bytes());
            code.push(0x52); // MSTORE
        }
        // CALL(GAS, address, 0, 0, len, 0, 0); POP
        code.extend([0x60, 0x00, 0x60, 0x00, 0x61]);
        code.extend((call.len() as u16).to_be_bytes());
        code.extend([0x60, 0x00, 0x60, 0x00, 0x73]);
        code.extend(log.address);
        code.extend([0x5a, 0xf1, 0x50]);
    }
    match status {
        "success" => code.push(0x00),
        "revert" => code.extend([0x60, 0x00, 0x60, 0x00, 0xfd]),
        "halt" => code.push(0xfe),
        other => panic!("{other}"),
    }
    code
}

fn install(st: &mut EvmStateAdapter, a: Address, code: &[u8]) {
    st.set_contract(a, keccak256(code), code.to_vec());
}

fn parse_logs(s: &str) -> Vec<TxLog> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split(',')
        .map(|l| {
            let q: Vec<&str> = l.split(':').collect();
            TxLog {
                address: fixed(q[0]),
                topics: if q[1].is_empty() { Vec::new() } else { q[1].split('.').map(fixed).collect() },
                data: hex(q[2]),
            }
        })
        .collect()
}

fn run_block(
    st: &mut EvmStateAdapter,
    txs: &[Transaction],
    sink: &mut dyn L1EffectSink,
    disabled: &dyn Fn(u8, u32) -> bool,
) -> evm::BlockOutput {
    build_evm_block_and_apply_l1_effects(
        st,
        HyperEvmBlockEnv::build(100, 1_700_000_000, EvmBlockKind::Big, 0, HyperEvmSpecId::Prague, 0, 0, 0),
        ExecutorConfig::default(),
        txs,
        None,
        disabled,
        sink,
    )
    .unwrap()
}

#[test]
fn every_interpreted_block_runs_through_the_executor() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-011-i3918-builder-log-scan/cases.tsv"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let emitter = emitter();
    let (mut rows, mut deposits_seen, mut actions_seen) = (0, 0, 0);
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let (builder, name, want_deposits, want_actions) = (f[0], f[1], f[2], f[3]);
        let disabled: BTreeSet<(u8, u32)> = if f[7] == "-" {
            BTreeSet::new()
        } else {
            f[7].split(',')
                .map(|p| {
                    let (v, a) = p.split_once('.').unwrap();
                    (v.parse().unwrap(), a.parse().unwrap())
                })
                .collect()
        };
        let users = Refusals(if f[8] == "-" {
            BTreeSet::new()
        } else {
            f[8].split(',')
                .map(|p| {
                    let (u, why) = p.split_once('.').unwrap();
                    (fixed(u), why.to_string())
                })
                .collect()
        });

        let mut st = EvmStateAdapter::new();
        st.set_account(ALICE, EvmAccountRecord { nonce: 0, balance: 10u128.pow(24), code_hash: [0; 32] });
        let mut txs = Vec::new();
        let mut statuses = Vec::new();
        for (n, tx) in f[6].split(';').enumerate() {
            let p: Vec<&str> = tx.split('|').collect();
            let logs = parse_logs(p[2]);
            for log in &logs {
                install(&mut st, log.address, &emitter);
            }
            let mut to = [0xd0; 20];
            to[19] = n as u8;
            install(&mut st, to, &dispatcher(&logs, p[1]));
            let mut t = Transaction::legacy(
                ALICE,
                TxKind::Call(to),
                n as u64,
                U256::ZERO,
                Vec::new(),
                2_000_000,
                U256::from_u64(1_000_000_000),
            );
            t.hash = fixed(p[0]);
            txs.push(t);
            statuses.push(p[1].to_string());
        }

        let mut exchange = Exchange { effects: Vec::new(), users };
        let out = run_block(&mut st, &txs, &mut exchange, &|v, a| disabled.contains(&(v, a)));
        assert!(out.rejected.is_empty(), "{builder} {name}: {:?}", out.rejected);
        for ((_, r), want) in out.receipts.iter().zip(&statuses) {
            let got = match r.exit {
                ExitKind::Success => "success",
                ExitKind::Revert => "revert",
                ExitKind::Halt(_) => "halt",
            };
            assert_eq!(got, want, "{builder} {name}: status");
        }
        assert_eq!(out.l1_effects, exchange.effects);

        let first_action = out
            .l1_effects
            .iter()
            .position(|e| matches!(e, L1Effect::CoreWriterAction { .. }))
            .unwrap_or(out.l1_effects.len());
        let mut deposits = Vec::new();
        let mut actions = Vec::new();
        for (i, e) in out.l1_effects.iter().enumerate() {
            match e {
                L1Effect::Deposit { tx_index, record } => {
                    assert!(i < first_action, "{builder} {name}: deposit after an action");
                    assert_eq!(record.context, txs[*tx_index].hash);
                    deposits.push(format!(
                        "{}/{}/{}/{}",
                        enc(&record.context),
                        record.token,
                        record.amount,
                        enc(&record.user)
                    ));
                }
                L1Effect::CoreWriterAction { tx_index, context, user, action_id, .. } => {
                    assert_eq!(*context, txs[*tx_index].hash);
                    let (tag, _, _) = evm::core_writer_action::core_writer_action_variant(*action_id).unwrap();
                    actions.push(format!("{tag:02x}/{}/{}", enc(user), enc(context)));
                }
            }
        }
        deposits_seen += deposits.len();
        actions_seen += actions.len();
        let got_deposits = if deposits.is_empty() { "-".to_string() } else { deposits.join(" ") };
        let got_actions = if actions.is_empty() { "-".to_string() } else { actions.join(" ") };
        assert_eq!(got_deposits, want_deposits, "{builder} {name}: deposits");
        assert_eq!(got_actions, want_actions, "{builder} {name}: actions");

        // One sender: its total is the block's gas, which is the last row's cumulative gas.
        assert_eq!(out.gas_by_address, BTreeMap::from([(ALICE, out.gas_used)]));
        assert_eq!(out.receipts.last().unwrap().1.cumulative_gas_used, out.gas_used);
        rows += 1;
    }
    assert_eq!(rows, 48);
    println!("blocks {rows} deposits {deposits_seen} actions {actions_seen}");
    assert!(deposits_seen > 0 && actions_seen > 0);
}

#[test]
fn gas_is_totalled_per_sender() {
    let mut st = EvmStateAdapter::new();
    for a in [ALICE, BOB] {
        st.set_account(a, EvmAccountRecord { nonce: 0, balance: 10u128.pow(24), code_hash: [0; 32] });
    }
    let target = [0xd0; 20];
    install(&mut st, target, &dispatcher(&[], "success"));
    let tx = |from, nonce, data: Vec<u8>| {
        Transaction::legacy(from, TxKind::Call(target), nonce, U256::ZERO, data, 100_000, U256::from_u64(1_000_000_000))
    };
    let txs = [tx(ALICE, 0, vec![1; 10]), tx(BOB, 0, vec![]), tx(ALICE, 1, vec![])];
    let mut sink = Vec::new();
    let out = run_block(&mut st, &txs, &mut sink, &|_, _| false);
    let used: Vec<u64> = out.receipts.iter().map(|(_, r)| r.gas_used).collect();
    assert_eq!(
        out.gas_by_address,
        BTreeMap::from([(ALICE, used[0] + used[2]), (BOB, used[1])])
    );
    let mut cumulative = 0;
    for (_, r) in &out.receipts {
        cumulative += r.gas_used;
        assert_eq!(r.cumulative_gas_used, cumulative);
    }
    assert_eq!(out.gas_used, cumulative);
}
