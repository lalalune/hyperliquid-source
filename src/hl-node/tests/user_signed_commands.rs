//! `delegate`, `staking-deposit` and `staking-withdrawal` (node #115 command
//! tags 6, 7 and 8) run as processes with keys made by the test. Nothing is
//! sent: the process stops where the target would send.
//! See RE-012-i3929-user-signed-cli-commands.
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use hl_node::action_wire::eip712::ChainSelector;
use hl_node::action_wire::user::{UserAction, UserSignedAction};
use hl_node::action_wire::{ActionContext, keccak256};
use hl_node::node115_consensus::verification_primitives;
use hl_node::user_signed_cli::SIGNATURE_CHAIN_ID_LE;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hl-node")).args(args).output().unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn test_key(label: &str) -> String {
    keccak256(label.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let text = text.strip_prefix("0x").unwrap();
    assert_eq!(text.len(), 2 * N, "{text}");
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

/// The stop line: wire name, signer, nonce and the 65-byte record of the
/// recovery wrapper (`r`, `s` little endian, then `v`).
fn stop_of(out: &Output, command: &str) -> (String, [u8; 20], u64, [u8; 65]) {
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let text = std::str::from_utf8(&out.stderr).unwrap();
    let line = text.strip_suffix('\n').unwrap();
    let line = line.strip_suffix("; not sent: networking is disabled offline").unwrap();
    let mut words = line.strip_prefix(&format!("hl-node: {command} ")).unwrap().split(' ');
    let wire = words.next().unwrap().to_owned();
    let mut field = |name: &str| words.next().unwrap().strip_prefix(name).unwrap().strip_prefix('=').unwrap().to_owned();
    let signer = unhex(&field("signer"));
    let nonce = field("nonce").parse().unwrap();
    let mut r: [u8; 32] = unhex(&field("r"));
    let mut s: [u8; 32] = unhex(&field("s"));
    let v: u8 = field("v").parse().unwrap();
    r.reverse();
    s.reverse();
    let mut record = [0u8; 65];
    record[..32].copy_from_slice(&r);
    record[32..64].copy_from_slice(&s);
    record[64] = v;
    (wire, signer, nonce, record)
}

#[test]
fn staking_commands_are_signed_and_not_sent() {
    let curve = &verification_primitives().curve;
    let validator = [0x3c_u8; 20];
    let validator_text = format!("0x{}", "3c".repeat(20));
    for label in ["first", "second"] {
        let key = test_key(label);
        let signer = hl_node::wallet::load_wallet(Some(&key));
        for (name, chain) in [("Testnet", ChainSelector::Testnet), ("Mainnet", ChainSelector::Mainnet)] {
            let cases: [(&[&str], &str, &str, fn(u64) -> UserAction<'static>); 4] = [
                (&["staking-deposit", "1000"], "staking-deposit", "cDeposit", |n| UserAction::CDeposit { wei: 1000, nonce: n }),
                (&["staking-withdrawal", "18446744073709551615"], "staking-withdrawal", "cWithdraw", |n| UserAction::CWithdraw {
                    wei: u64::MAX,
                    nonce: n,
                }),
                (&["delegate", &validator_text, "7"], "delegate", "tokenDelegate", |n| UserAction::TokenDelegate {
                    validator: [0x3c; 20],
                    wei: 7,
                    is_undelegate: false,
                    nonce: n,
                }),
                (&["delegate", "--undelegate", &validator_text, "7"], "delegate", "tokenDelegate", |n| {
                    UserAction::TokenDelegate { validator: [0x3c; 20], wei: 7, is_undelegate: true, nonce: n }
                }),
            ];
            for (tail, command, wire_name, action) in cases {
                let mut args = vec!["--chain", name, "--key", &key];
                args.extend_from_slice(tail);
                let before = now_ms();
                let out = run(&args);
                let after = now_ms();
                let (wire, line_signer, nonce, record) = stop_of(&out, command);
                assert_eq!(wire, wire_name);
                assert_eq!(line_signer, signer);
                // The one nonce of a fresh process is its clock.
                assert!(before <= nonce && nonce <= after, "{before} {nonce} {after}");
                let signed = UserSignedAction { signature_chain_id_le: SIGNATURE_CHAIN_ID_LE, chain, action: action(nonce) };
                let context = ActionContext { chain, nonce, vault_address: None, expires_after: None };
                assert_eq!(signed.recover_signer(&context, curve, &record, None), Ok(signer));
                // Controls: the opposite delegate flag or chain recovers another address.
                if let UserAction::TokenDelegate { validator: v, wei, is_undelegate, nonce } = signed.action {
                    assert_eq!(v, validator);
                    let flipped = UserAction::TokenDelegate { validator: v, wei, is_undelegate: !is_undelegate, nonce };
                    let other = UserSignedAction { action: flipped, ..signed };
                    assert_ne!(other.recover_signer(&context, curve, &record, None), Ok(signer));
                }
                let flipped = if chain == ChainSelector::Mainnet { ChainSelector::Testnet } else { ChainSelector::Mainnet };
                let other = UserSignedAction { chain: flipped, ..signed };
                let ctx = ActionContext { chain: flipped, ..context };
                assert_ne!(other.recover_signer(&ctx, curve, &record, None), Ok(signer));
            }
        }
    }
}

#[test]
fn invalid_arguments_and_missing_keys_fail_before_signing() {
    // The parser rejects the values before any case runs.
    let out = run(&["--chain", "Testnet", "--key", &test_key("x"), "staking-deposit", "-1"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let out = run(&["--chain", "Testnet", "--key", &test_key("x"), "delegate", "0x12", "1"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    // No key: the wallet loader panics before a signature exists.
    let out = run(&["--chain", "Testnet", "staking-withdrawal", "5"]);
    assert_ne!(out.status.code(), Some(3), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("r=0x"), "{out:?}");
}
