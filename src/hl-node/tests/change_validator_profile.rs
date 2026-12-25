//! `change-validator-profile` (node #115 command tags 0/1, case `0x2ae481b`)
//! runs as a process with a key made by the test. Nothing is sent: the
//! process stops where the target would send, and the `--node-ip` path,
//! which needs the abci state and a public IP lookup, is refused.
//! See RE-012-i3929-change-validator-profile.
use std::net::Ipv4Addr;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use hl_node::action_wire::eip712::ChainSelector;
use hl_node::action_wire::user::ContainerMode;
use hl_node::action_wire::{ActionContext, keccak256};
use hl_node::change_validator_profile::{NODE_IP_REFUSAL, ProfileChange};
use hl_node::node115_consensus::verification_primitives;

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
    let text = text.strip_prefix("0x").unwrap_or(text);
    assert_eq!(text.len(), 2 * N, "{text}");
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

struct Stop {
    signer: [u8; 20],
    nonce: u64,
    expires_after: u64,
    record: [u8; 65],
}

fn parse(out: &Output) -> Stop {
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let err = std::str::from_utf8(&out.stderr).unwrap();
    let line = err.strip_suffix("; not sent: networking is disabled offline\n").unwrap();
    let mut words = line.strip_prefix("hl-node: change-validator-profile CValidatorAction ").unwrap().split(' ');
    let mut field = |name: &str| words.next().unwrap().strip_prefix(name).unwrap().strip_prefix('=').unwrap().to_owned();
    let signer = unhex(&field("signer"));
    let nonce = field("nonce").parse().unwrap();
    let expires_after = field("expires_after").parse().unwrap();
    let mut r: [u8; 32] = unhex(&field("r"));
    let mut s: [u8; 32] = unhex(&field("s"));
    let v: u8 = field("v").parse().unwrap();
    r.reverse();
    s.reverse();
    let mut record = [0u8; 65];
    record[..32].copy_from_slice(&r);
    record[32..64].copy_from_slice(&s);
    record[64] = v;
    Stop { signer, nonce, expires_after, record }
}

#[test]
fn profile_change_is_signed_on_the_l1_route_and_not_sent() {
    let curve = &verification_primitives().curve;
    let key = test_key("validator owner");
    let signer = hl_node::wallet::load_wallet(Some(&key));
    let signer_arg = format!("0x{}", "ab".repeat(20));
    // The state file is only read on the --node-ip path: a missing one is fine here.
    let state = "/nonexistent/abci_state.rmp";
    let cases: [(&[&str], ProfileChange); 2] = [
        (&[], ProfileChange::default()),
        (
            &[
                "--name", "validator one", "--description", "d", "--unjailed", "--disable-delegations", "false",
                "--commission-bps", "250", "--signer", &signer_arg,
            ],
            ProfileChange {
                node_ip: None,
                name: Some("validator one".into()),
                description: Some("d".into()),
                unjailed: true,
                disable_delegations: Some(false),
                commission_bps: Some(250),
                signer: Some([0xab; 20]),
            },
        ),
    ];
    for (name, chain) in [("Testnet", ChainSelector::Testnet), ("Mainnet", ChainSelector::Mainnet)] {
        for (extra, change) in &cases {
            let mut args = vec!["--chain", name, "--key", &key, "change-validator-profile", state];
            args.extend_from_slice(extra);
            let before = now_ms();
            let out = run(&args);
            let after = now_ms();
            let got = parse(&out);
            assert_eq!(got.signer, signer);
            assert!(before <= got.nonce && got.nonce <= after, "{before} {} {after}", got.nonce);
            // Index 17 is not exempt: the builder's clock plus 30 s.
            assert!(got.nonce + 30_000 <= got.expires_after && got.expires_after <= after + 30_000);

            let body = change.action().encode(ContainerMode::Map).unwrap();
            let context =
                ActionContext { chain, nonce: got.nonce, vault_address: None, expires_after: Some(got.expires_after) };
            assert_eq!(context.recover_l1_signer(curve, &body, &got.record), Ok(signer));
            // Controls: another chain, expiry or profile field signs another signer.
            let flipped = if chain == ChainSelector::Mainnet { ChainSelector::Testnet } else { ChainSelector::Mainnet };
            let other = ActionContext { chain: flipped, ..context };
            assert_ne!(other.recover_l1_signer(curve, &body, &got.record), Ok(signer));
            let other = ActionContext { expires_after: None, ..context };
            assert_ne!(other.recover_l1_signer(curve, &body, &got.record), Ok(signer));
            let changed = ProfileChange { unjailed: !change.unjailed, ..change.clone() };
            let other_body = changed.action().encode(ContainerMode::Map).unwrap();
            assert_ne!(context.recover_l1_signer(curve, &other_body, &got.record), Ok(signer));
        }
    }
}

#[test]
fn node_ip_path_is_refused_without_signing() {
    let key = test_key("validator owner");
    let out = run(&["--chain", "Testnet", "--key", &key, "change-validator-profile", "state", "--node-ip", "8.8.4.4"]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stderr), format!("{NODE_IP_REFUSAL}\n"));
    // The parsed IP is the one the action would carry.
    let mut values = std::collections::BTreeMap::new();
    values.insert("node-ip".to_string(), "8.8.4.4".to_string());
    let change = hl_node::change_validator_profile::from_values(&values, &Default::default()).unwrap();
    assert_eq!(change.node_ip, Some(Ipv4Addr::new(8, 8, 4, 4)));
}

#[test]
fn missing_key_or_bad_argument_fails_before_signing() {
    let out = run(&["--chain", "Testnet", "change-validator-profile", "state"]);
    assert_ne!(out.status.code(), Some(3), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("r=0x"), "{out:?}");
    let key = test_key("x");
    for bad in [
        &["--commission-bps", "-1"][..],
        &["--disable-delegations", "True"],
        &["--signer", "0x12"],
        &["--node-ip", "999.0.0.1"],
    ] {
        let mut args = vec!["--chain", "Testnet", "--key", &key, "change-validator-profile", "state"];
        args.extend_from_slice(bad);
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{bad:?} {out:?}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("r=0x"), "{out:?}");
    }
    // No state-file argument at all.
    let out = run(&["--chain", "Testnet", "--key", &key, "change-validator-profile"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}
