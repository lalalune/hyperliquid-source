//! `approve-non-expiring-agent` (node #115 command tag 15, case `0x2ae556d`)
//! runs as a process with a key made by the test. Nothing is sent: the
//! process stops where the target would send.
//! See RE-012-i3929-approve-non-expiring-agent.
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use hl_node::action_wire::eip712::ChainSelector;
use hl_node::action_wire::user::{UserAction, UserSignedAction};
use hl_node::action_wire::{ActionContext, keccak256};
use hl_node::approve_agent::{AGENT_NAME, signature_chain_id_le};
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

struct Run {
    signer: [u8; 20],
    agent: [u8; 20],
    nonce: u64,
    record: [u8; 65],
    secret: [u8; 32],
    printed_agent: [u8; 20],
}

fn parse(out: &Output) -> Run {
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let err = std::str::from_utf8(&out.stderr).unwrap();
    let line = err.strip_suffix("; not sent: networking is disabled offline\n").unwrap();
    let mut words = line.strip_prefix("hl-node: approve-non-expiring-agent approveAgent ").unwrap().split(' ');
    let mut field = |name: &str| words.next().unwrap().strip_prefix(name).unwrap().strip_prefix('=').unwrap().to_owned();
    let signer = unhex(&field("signer"));
    let agent = unhex(&field("agent"));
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

    // Two warning lines on standard output, wallet first (templates 0x436a37, 0x432c18).
    let text = std::str::from_utf8(&out.stdout).unwrap();
    let blocks: Vec<&str> = text.split_terminator("\n\n\n").collect();
    assert_eq!(blocks.len(), 2, "{text:?}");
    let tail = |block: &str, header: &str| {
        let (head, value) = block.split_once(" @@ ").unwrap();
        assert!(head.ends_with("Z WARN >>> hl-node"), "{head}");
        value.strip_prefix(header).unwrap().to_owned()
    };
    let secret_text = tail(blocks[0], "Publisher wallet:\n");
    assert_eq!(secret_text.len(), 64, "no 0x prefix: {secret_text}");
    assert!(secret_text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let address_text = tail(blocks[1], "Publisher address:\n");
    assert!(address_text.starts_with("0x"));
    Run { signer, agent, nonce, record, secret: unhex(&secret_text), printed_agent: unhex(&address_text) }
}

#[test]
fn agent_is_drawn_signed_for_its_chain_and_not_sent() {
    let curve = &verification_primitives().curve;
    let key = test_key("owner");
    let signer = hl_node::wallet::load_wallet(Some(&key));
    let mut agents = Vec::new();
    for (name, chain) in [("Testnet", ChainSelector::Testnet), ("Mainnet", ChainSelector::Mainnet)] {
        let before = now_ms();
        let out = run(&["--chain", name, "--key", &key, "approve-non-expiring-agent"]);
        let after = now_ms();
        let got = parse(&out);
        assert_eq!(got.signer, signer);
        assert!(before <= got.nonce && got.nonce <= after, "{before} {} {after}", got.nonce);
        // The printed secret is the agent's key, and the printed address its address.
        let secret_hex: String = got.secret.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hl_node::wallet::load_wallet(Some(&secret_hex)), got.agent);
        assert_eq!(got.printed_agent, got.agent);
        assert_ne!(got.agent, signer);

        let action = UserAction::ApproveAgent { agent_address: got.agent, agent_name: Some(AGENT_NAME), nonce: got.nonce };
        let signed = UserSignedAction { signature_chain_id_le: signature_chain_id_le(chain), chain, action };
        let context = ActionContext { chain, nonce: got.nonce, vault_address: None, expires_after: None };
        assert_eq!(signed.recover_signer(&context, curve, &got.record, None), Ok(signer));
        // Controls: the other chain's signatureChainId, another name, another agent.
        let other_chain = if chain == ChainSelector::Mainnet { ChainSelector::Testnet } else { ChainSelector::Mainnet };
        let other = UserSignedAction { signature_chain_id_le: signature_chain_id_le(other_chain), ..signed };
        assert_ne!(other.recover_signer(&context, curve, &got.record, None), Ok(signer));
        let renamed = UserAction::ApproveAgent { agent_address: got.agent, agent_name: None, nonce: got.nonce };
        let other = UserSignedAction { action: renamed, ..signed };
        assert_ne!(other.recover_signer(&context, curve, &got.record, None), Ok(signer));
        let moved = UserAction::ApproveAgent { agent_address: [0x11; 20], agent_name: Some(AGENT_NAME), nonce: got.nonce };
        let other = UserSignedAction { action: moved, ..signed };
        assert_ne!(other.recover_signer(&context, curve, &got.record, None), Ok(signer));
        agents.push(got.agent);
    }
    // Each process draws a new agent key.
    assert_ne!(agents[0], agents[1]);
}

#[test]
fn missing_key_or_extra_argument_fails_before_a_key_is_drawn() {
    let out = run(&["--chain", "Testnet", "approve-non-expiring-agent"]);
    assert_ne!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("r=0x"), "{out:?}");
    let out = run(&["--chain", "Testnet", "--key", &test_key("x"), "approve-non-expiring-agent", "extra"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
}
