//! Replays the node #115 interpretations of the block builders' log scan
//! (research/work-items/RE-011-i3918-builder-log-scan/cases.tsv, three builders) against
//! `evm::block_log_scan`, with the deposit filter and the CoreWriter rules of this crate.
use evm::block_log_scan::{ExecutionStatus, ScannedLogs};
use evm::core_writer_action::core_writer_action_variant;
use evm::core_writer_gate::{core_writer_user_gate, CoreWriterUserState};
use evm::deposit_filter::deposit_record;
use evm::executor::raw_action_topic;
use evm::journal::Log;
use evm::system::{
    core_writer_action_values_admitted, decode_core_writer_action9, parse_core_writer_frame,
    split_core_writer_payload, CORE_WRITER_ADDRESS,
};
use std::cell::RefCell;
use std::collections::BTreeSet;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fixed<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// The token map and HYPE token the interpreted blocks use (emulate.py TOKEN_MAP, HYPE_TOKEN).
const TOKEN_A: [u8; 20] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x01,
];
const TOKEN_B: [u8; 20] = [
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x02,
];
const HYPE_TOKEN: u64 = 150;

struct Refusals(BTreeSet<([u8; 20], String)>);

impl Refusals {
    fn has(&self, user: &[u8; 20], why: &str) -> bool {
        self.0.contains(&(*user, why.to_string()))
    }
}

impl CoreWriterUserState for Refusals {
    fn is_multi_sig(&self, user: &[u8; 20]) -> bool {
        self.has(user, "multisig")
    }
    fn has_user_state(&self, user: &[u8; 20]) -> bool {
        !self.has(user, "unknown")
    }
    fn is_vault(&self, user: &[u8; 20]) -> bool {
        self.has(user, "vault")
    }
}

/// The element fields the interpreter reads back: tag byte, user (`+0xf0`) and context (`+0x104`).
fn core_writer(
    log: &Log,
    context: &[u8; 32],
    disabled: &BTreeSet<(u8, u32)>,
    users: &Refusals,
) -> Option<String> {
    if log.address != CORE_WRITER_ADDRESS
        || log.topics.len() != 2
        || log.topics[0] != raw_action_topic()
    {
        return None;
    }
    let user: [u8; 20] = log.topics[1][12..].try_into().unwrap();
    // Every interpreted log carries canonical ABI `bytes` (offset 0x20, length, zero padding).
    let len = u64::from_be_bytes(log.data[56..64].try_into().unwrap()) as usize;
    let raw = &log.data[64..64 + len];
    let frame = parse_core_writer_frame(raw, |v, a| disabled.contains(&(v, a))).ok()?;
    if frame.action_id == 9 {
        decode_core_writer_action9(frame.payload).ok()?;
    } else {
        let words = split_core_writer_payload(frame.action_id, frame.payload)?.ok()?;
        if !core_writer_action_values_admitted(frame.action_id, &words) {
            return None;
        }
    }
    core_writer_user_gate(users, &user).ok()?;
    let (tag, _, _) = core_writer_action_variant(frame.action_id)?;
    Some(format!("{tag:02x}/{}/{}", enc(&user), enc(context)))
}

#[test]
fn every_interpreted_block_matches() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-011-i3918-builder-log-scan/cases.tsv"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut rows = 0;
    let mut builders = BTreeSet::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let (builder, name, want_deposits, want_actions, want_calls) =
            (f[0], f[1], f[2], f[3], f[4]);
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
        let mut scanned: ScannedLogs<String> = ScannedLogs::default();
        let mut calls = Vec::new();
        for tx in f[6].split(';') {
            let p: Vec<&str> = tx.split('|').collect();
            let hash: [u8; 32] = fixed(p[0]);
            let status = match p[1] {
                "success" => ExecutionStatus::Success,
                "revert" => ExecutionStatus::Revert,
                "halt" => ExecutionStatus::Halt,
                other => panic!("{other}"),
            };
            let logs: Vec<Log> = if p[2].is_empty() {
                Vec::new()
            } else {
                p[2].split(',')
                    .map(|l| {
                        let q: Vec<&str> = l.split(':').collect();
                        Log {
                            address: fixed(q[0]),
                            topics: q[1].split('.').map(fixed).collect(),
                            data: hex(q[2]),
                        }
                    })
                    .collect()
            };
            let trace = RefCell::new(Vec::new());
            let index = |log: &Log| {
                (log as *const Log as usize - logs.as_ptr() as usize) / size_of::<Log>()
            };
            let mark = |kind: &str, log: &Log, ctx: &[u8; 32]| {
                trace.borrow_mut().push(format!(
                    "{kind}:{}:{}",
                    index(log),
                    u8::from(*ctx == hash)
                ));
            };
            scanned.scan_transaction(
                &hash,
                status,
                &logs,
                |log, ctx| {
                    mark("filter", log, ctx);
                    deposit_record(
                        log,
                        |a| match *a {
                            TOKEN_A => Some((7, 0)),
                            TOKEN_B => Some((9, 2)),
                            _ => None,
                        },
                        Some(HYPE_TOKEN),
                        ctx,
                    )
                },
                |log, ctx| {
                    mark("parser", log, ctx);
                    core_writer(log, ctx, &disabled, &users)
                },
            );
            calls.extend(trace.into_inner());
            calls.push("|".to_string());
        }
        let deposits: Vec<String> = scanned
            .deposits
            .iter()
            .map(|d| {
                format!(
                    "{}/{}/{}/{}",
                    enc(&d.context),
                    d.token,
                    d.amount,
                    enc(&d.user)
                )
            })
            .collect();
        let got_deposits = if deposits.is_empty() {
            "-".to_string()
        } else {
            deposits.join(" ")
        };
        let got_actions = if scanned.actions.is_empty() {
            "-".to_string()
        } else {
            scanned.actions.join(" ")
        };
        let got_calls = calls.join(" ").replace(" |", "|");
        assert_eq!(got_deposits, want_deposits, "{builder} {name}: deposits");
        assert_eq!(got_actions, want_actions, "{builder} {name}: actions");
        assert_eq!(got_calls, want_calls, "{builder} {name}: calls");
        builders.insert(builder.to_string());
        rows += 1;
    }
    assert_eq!(rows, 48);
    assert_eq!(builders.len(), 3);
}

#[test]
fn failed_transactions_are_not_scanned() {
    let log = Log {
        address: CORE_WRITER_ADDRESS,
        topics: vec![raw_action_topic(), [0; 32]],
        data: vec![],
    };
    for status in [ExecutionStatus::Revert, ExecutionStatus::Halt] {
        let mut scanned: ScannedLogs<()> = ScannedLogs::default();
        scanned.scan_transaction(
            &[0; 32],
            status,
            std::slice::from_ref(&log),
            |_, _| panic!("filter"),
            |_, _| panic!("parser"),
        );
        assert_eq!(scanned, ScannedLogs::default());
    }
}
