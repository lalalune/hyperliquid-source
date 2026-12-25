//! `send-signed-action` (node #115 command tag 5, case 0x2ae50d4) run as a
//! process with keys made by the test. Nothing is sent: the process stops
//! where the target would send. See RE-012-i11358-send-signed-action.
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use hl_node::action_wire::eip712::ChainSelector;
use hl_node::action_wire::{ActionContext, keccak256};
use hl_node::node115_consensus::verification_primitives;
use hl_node::send_signed::{EXPIRY_MS, unit_body};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hl-node")).args(args).output().unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

/// A key made for this test only, as 64 hex digits.
fn test_key(label: &str) -> String {
    keccak256(label.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let text = text.strip_prefix("0x").unwrap();
    assert_eq!(text.len(), 2 * N, "{text}");
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

struct Stop {
    action: String,
    signer: [u8; 20],
    nonce: u64,
    expires_after: Option<u64>,
    record: [u8; 65],
}

fn stop_of(out: &Output) -> Stop {
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let text = std::str::from_utf8(&out.stderr).unwrap();
    let line = text.strip_suffix('\n').unwrap();
    let line = line.strip_suffix("; not sent: networking is disabled offline").unwrap();
    let mut words = line.strip_prefix("hl-node: send-signed-action ").unwrap().split(' ');
    let action = words.next().unwrap().to_owned();
    let mut field = |name: &str| words.next().unwrap().strip_prefix(name).unwrap().strip_prefix('=').unwrap().to_owned();
    let signer = unhex(&field("signer"));
    let nonce = field("nonce").parse().unwrap();
    let expires_after = match field("expires_after").as_str() {
        "none" => None,
        t => Some(t.parse().unwrap()),
    };
    let r: [u8; 32] = unhex(&field("r"));
    let s: [u8; 32] = unhex(&field("s"));
    let v: u8 = field("v").parse().unwrap();
    let mut record = [0u8; 65];
    record[..32].copy_from_slice(&r);
    record[..32].reverse();
    record[32..64].copy_from_slice(&s);
    record[32..64].reverse();
    record[64] = v;
    Stop { action, signer, nonce, expires_after, record }
}

#[test]
fn unit_actions_are_signed_and_not_sent() {
    let curve = &verification_primitives().curve;
    let chains = [
        ("Local", ChainSelector::Local),
        ("Sandbox", ChainSelector::Sandbox),
        ("Testnet", ChainSelector::Testnet),
        ("Mainnet", ChainSelector::Mainnet),
    ];
    for label in ["first", "second"] {
        let key = test_key(label);
        let signer = hl_node::wallet::load_wallet(Some(&key));
        for (name, chain) in chains {
            for (index, json) in [
                (0, r#"{"type":"noop"}"#),
                (5, r#" {"type":"claimRewards"} "#),
                (72, r#"{"type":"agentEnableDexAbstraction"}"#),
            ] {
                let before = now_ms();
                let out = run(&["--chain", name, "--key", &key, "send-signed-action", json]);
                let after = now_ms();
                let stop = stop_of(&out);
                assert_eq!(stop.signer, signer);
                assert_eq!(stop.action, hl_node::action_wire::variants::ACTION_VARIANTS[index].wire_name);
                // A new process starts its counter at the clock (0x150bf10).
                assert!((before..=after).contains(&stop.nonce), "{before} {} {after}", stop.nonce);
                let expiry = stop.expires_after.unwrap();
                assert!((before + EXPIRY_MS..=after + EXPIRY_MS).contains(&expiry));
                assert!(matches!(stop.record[64], 27 | 28));
                let context = ActionContext {
                    chain,
                    nonce: stop.nonce,
                    vault_address: None,
                    expires_after: stop.expires_after,
                };
                let body = unit_body(index).unwrap();
                assert_eq!(context.recover_l1_signer(curve, &body, &stop.record), Ok(signer), "{name} {json}");
                // Controls: the signature does not recover to the signer under another context.
                let other = ActionContext { vault_address: Some([0; 20]), ..context };
                assert_ne!(other.recover_l1_signer(curve, &body, &stop.record), Ok(signer));
                let other = ActionContext { expires_after: Some(expiry + 1), ..context };
                assert_ne!(other.recover_l1_signer(curve, &body, &stop.record), Ok(signer));
            }
        }
    }
}

#[test]
fn actions_without_a_reconstructed_signer_or_body_stop_unsigned() {
    let key = test_key("routes");
    for (json, line) in [
        (
            r#"{"type":"usdSend","signatureChainId":"0x66eee","hyperliquidChain":"Testnet","destination":"0x0000000000000000000000000000000000000001","amount":"1","time":1}"#,
            "hl-node: send-signed-action usdSend: its signer arm in 0x36c5350 is not reconstructed; nothing was signed or sent\n",
        ),
        (
            r#"{"type":"perpDeploy","registerAsset":{"maxGas":null,"assetRequest":{"coin":"","szDecimals":0,"oraclePx":"","marginTableId":1,"onlyIsolated":false},"dex":"","schema":null}}"#,
            "hl-node: send-signed-action perpDeploy: its MessagePack body is not built from JSON in this reconstruction; nothing was signed or sent\n",
        ),
    ] {
        let out = run(&["--chain", "Testnet", "--key", &key, "send-signed-action", json]);
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(std::str::from_utf8(&out.stderr).unwrap(), line);
    }
}

/// Covered L1 payloads (RE-012-i11358-send-signed-l1-bodies, -wave2, -wave3, -wave4 and -wave5): the body is
/// the named MessagePack of the parsed action, checked by recovery.
#[test]
fn covered_l1_payloads_are_signed_and_not_sent() {
    let curve = &verification_primitives().curve;
    let key = test_key("l1 bodies");
    let signer = hl_node::wallet::load_wallet(Some(&key));
    for (name, chain) in [("Testnet", ChainSelector::Testnet), ("Mainnet", ChainSelector::Mainnet)] {
        for json in [
            r#"{"type":"cancel","cancels":[{"a":0,"o":1}]}"#,
            r#"{"type":"order","orders":[{"a":3,"b":true,"p":"20.1","s":"1.5","r":false,"t":{"limit":{"tif":"Gtc"}}}],"grouping":"na"}"#,
            r#"{"type":"updateLeverage","asset":4,"isCross":true,"leverage":10}"#,
            r#"{"type":"scheduleCancel"}"#,
            r#"{"type":"vaultTransfer","vaultAddress":"0x0000000000000000000000000000000000000001","isDeposit":true,"usd":5}"#,
            r#"{"type":"subAccountTransfer","subAccountUser":"0x0000000000000000000000000000000000000002","isDeposit":false,"usd":7}"#,
            r#"{"type":"voteL1Hash","height":9,"l1Hash":"0x0101010101010101010101010101010101010101010101010101010101010101","signature":{"r":"0x1f","s":"0x2","v":27}}"#,
            r#"{"type":"SystemSendAssetAction","destination":"0x0000000000000000000000000000000000000003","fromSubAccount":null,"sourceDexOrSpot":1,"destinationDexOrSpot":null,"token":2,"wei":11}"#,
            r#"{"type":"VoteEthFinalizedValidatorSetUpdateAction","validatorSet":{"profiles":["7-0x1111111111111111111111111111111111111111-0x2222222222222222222222222222222222222222"],"epoch":2}}"#,
            r#"{"type":"CSignerAction","unjailSelf":null}"#,
            r#"{"type":"evmRawTx","data":"0x0102"}"#,
            r#"{"type":"spotDeploy","setDeployerLabel":{"label":"L"}}"#,
        ] {
            let out = run(&["--chain", name, "--key", &key, "send-signed-action", json]);
            let stop = stop_of(&out);
            assert_eq!(stop.signer, signer);
            let action = hl_node::send_signed::parse_action(json);
            assert_eq!(stop.action, json[9..].split('"').next().unwrap());
            let body = hl_node::l1_action_body::encode(&action).unwrap();
            let context = ActionContext { chain, nonce: stop.nonce, vault_address: None, expires_after: stop.expires_after };
            assert!(stop.expires_after.is_some());
            assert_eq!(context.recover_l1_signer(curve, &body, &stop.record), Ok(signer), "{name} {json}");
            // Control: the unit body of noop does not recover to the signer.
            let noop = unit_body(0).unwrap();
            assert_ne!(context.recover_l1_signer(curve, &noop, &stop.record), Ok(signer));
        }
    }
}

#[test]
fn the_wallet_is_loaded_before_the_action_is_read() {
    let key = test_key("order");
    for (args, message) in [
        (&["--chain", "Testnet", "send-signed-action", "not json"][..], "no wallet key provided"),
        (&["--chain", "Testnet", "--key", "0xab", "send-signed-action", "not json"], "could not parse wallet key"),
        (&["--chain", "Testnet", "--key", &key, "send-signed-action", "not json"], "could not parse action: Error("),
        (&["--chain", "Testnet", "--key", &key, "send-signed-action", r#"{"type":"noop"} x"#], "could not parse action: Error(\"trailing characters\""),
        (&["--chain", "Testnet", "--key", &key, "send-signed-action", r#"{"type":"nope"}"#], "could not parse action: Error("),
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(101), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(message), "{args:?}: {stderr}");
        assert!(!stderr.contains("send-signed-action noop"), "{stderr}");
    }
}
