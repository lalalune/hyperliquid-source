//! `change-validator-profile` (command tags 0 and 1, table index 12, case
//! `0x2ae481b`) up to the point where the target would send. Nothing here
//! opens a connection.
//!
//! Observed in #115 (research/work-items/RE-012-i3929-change-validator-profile):
//! the dispatch selector at parent `+0xc0` is the `commission_bps` option tag
//! itself (0 or 1, `sub $2; cmovae`), so both tags reach this case. The
//! case moves the parsed arguments into the executor: `commission_bps`
//! (`+0xc0`/`+0xc8` -> `+0x0`/`+0x8`), `abci_state_fln` (`+0xd0` -> `+0x138`),
//! `name` (`+0xe8` -> `+0x228`), `description` (`+0x100` -> `+0x240`),
//! `node_ip` (`+0x118` -> `+0x1e9`), `disable_delegations` (`+0x11d` ->
//! `+0x1ee`), `signer` (`+0x11e` -> `+0x1f0`) and `unjailed` (`+0x133` ->
//! `+0x1ef`). It loads the wallet (slot `0x64e73d8`, `0x564a410`).
//!
//! Only when `node_ip` is set (`cmpb $0, +0x1e9`) does it read the state
//! file (slot `0x64e73d0`, `0x564a680`), look up the wallet's validator
//! (`0x2db0380`; `unwrap` at `node/src/hl_node.rs:282:107`) and compare the
//! stored IP (`+0x38`) with the new one. If they differ it asks the address
//! lookup `0x1562670` (slot `0x64e0b48`: `hostname -I`, `ifconfig.me`,
//! `api.ipify.org`, `icanhazip.com`) for the machine's public IP, parses it
//! (`0x1687620`, `unwrap` at `hl_node.rs:286:55`), asserts it equals the new
//! IP (`"node ip to change to must match the machine's public ip: {}"`,
//! `hl_node.rs:289:25`), prints the warning `"checking reachability first
//! before changing validator ip from {} to {}"` and awaits the reachability
//! check (`0x2ae6d70`, the future `check-reachability` uses). That path needs
//! the #115 Exchange value codecs and a public network lookup; neither is
//! available offline, so [`run`] refuses it before signing anything.
//!
//! Without `node_ip` the state file is never opened. The case takes one
//! nonce (`0x15064f0`, slot `0x64e0a68`) and writes the request inline at
//! `0xd0(%rsp)`: `Some(nonce)` at `+0x0`/`+0x8`, the action tag `0x97`
//! (`CValidatorAction`, index 17) at `+0x10`, the `ChangeProfile` niche
//! `0x8000000000000000` at `+0x18`, then `commission_bps` `+0x20`, `name`
//! `+0x30`, `description` `+0x48`, `node_ip` `+0x60`, `disable_delegations`
//! `+0x65`, `signer` `+0x66` and `unjailed` `+0x7b`. The wallet goes to
//! `+0x100`, `vault_address: None` to `+0x108` and the chain byte to
//! `+0x11d`. The request builder `0x38d9c60` (slot `0x64e6c60`) then signs it
//! on the L1 route: index 17 is not exempt, so `expires_after` is the clock
//! plus 30 s, and its `0x79b290` entry is the L1 pad.

use std::net::Ipv4Addr;

use action_wire::eip712::ChainSelector;
use action_wire::user::nested::{CValidator, NestedAction};
use action_wire::variants::ACTION_VARIANTS;
use action_wire::{ActionContext, Address};

use crate::send_signed::{SignedRequest, expires_after, next_nonce, now_ms, sign_hash};

/// `movq $0x97, 0xe0(%rsp)` at `0x2ae4cf0`.
pub const ACTION_TAG: u64 = 0x97;

/// The parsed arguments, as the case moves them into the executor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileChange {
    pub node_ip: Option<Ipv4Addr>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub unjailed: bool,
    pub disable_delegations: Option<bool>,
    pub commission_bps: Option<u64>,
    pub signer: Option<Address>,
}

impl ProfileChange {
    /// The action the case writes at `+0x10..+0x7c`.
    pub fn action(&self) -> NestedAction<'_> {
        NestedAction::CValidator(CValidator::ChangeProfile {
            node_ip: self.node_ip,
            name: self.name.as_deref(),
            description: self.description.as_deref(),
            unjailed: self.unjailed,
            disable_delegations: self.disable_delegations,
            commission_bps: self.commission_bps,
            signer: self.signer,
        })
    }
}

/// Read the parsed arguments. The parser has already validated each value
/// (`0x56544b0` for `commission-bps`, the lowercase bool for
/// `disable-delegations`, the node-IP gate and `0x5654ab1` for `signer`).
pub fn from_values(
    values: &std::collections::BTreeMap<String, String>,
    flags: &std::collections::BTreeSet<String>,
) -> Option<ProfileChange> {
    let optional = |name: &str| values.get(name).cloned();
    Some(ProfileChange {
        node_ip: match values.get("node-ip") {
            Some(ip) => Some(ip.parse().ok()?),
            None => None,
        },
        name: optional("name"),
        description: optional("description"),
        unjailed: flags.contains("unjailed"),
        disable_delegations: match values.get("disable-delegations").map(String::as_str) {
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(_) => return None,
            None => None,
        },
        commission_bps: match values.get("commission-bps") {
            Some(bps) => Some(bps.parse().ok()?),
            None => None,
        },
        signer: match values.get("signer") {
            Some(text) => Some(node115_base::address_text::parse_address20(text).ok()?),
            None => None,
        },
    })
}

/// `0x38d9c60` on the L1 route with `vault_address: None`. The clock and
/// nonce are inputs so tests fix them.
pub fn build_request(
    secret: &[u8; 32],
    chain: ChainSelector,
    change: &ProfileChange,
    nonce: u64,
    now_ms: u64,
) -> SignedRequest {
    let action = change.action();
    let index = action.variant().index;
    let expires_after = expires_after(index, now_ms);
    let context = ActionContext { chain, nonce, vault_address: None, expires_after };
    let digest = action.signing_digest(&context, None).expect("a profile change fits the writer");
    SignedRequest { index, nonce, vault_address: None, expires_after, signature: sign_hash(secret, &digest) }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The line `hl-node` prints on standard error where the target would send.
pub fn stop_line(request: &SignedRequest, signer: Address) -> String {
    format!(
        "hl-node: change-validator-profile {} signer=0x{} nonce={} expires_after={} r=0x{} s=0x{} v={}; not sent: networking is disabled offline",
        ACTION_VARIANTS[request.index].wire_name,
        hex(&signer),
        request.nonce,
        request.expires_after.map_or("none".to_string(), |t| t.to_string()),
        hex(&request.signature.r),
        hex(&request.signature.s),
        request.signature.v,
    )
}

/// Why the `node_ip` path stops before signing.
pub const NODE_IP_REFUSAL: &str = "hl-node: change-validator-profile --node-ip: #115 reads the current IP from the abci state (its Exchange value codecs are not reconstructed) and asks a public service for this machine's IP; neither runs offline, so nothing was signed or sent";

/// The case, in the target's order: wallet, then either the node-IP checks
/// (refused here) or nonce, clock and signature. `Ok` is the stop line;
/// `Err` is the refusal. Either way nothing is sent.
pub fn run(key: Option<&str>, change: &ProfileChange, chain: ChainSelector) -> Result<String, String> {
    let (secret, signer) = crate::wallet::load_signing_key(key);
    if change.node_ip.is_some() {
        return Err(NODE_IP_REFUSAL.to_string());
    }
    let nonce = next_nonce();
    let request = build_request(&secret, chain, change, nonce, now_ms());
    Ok(stop_line(&request, signer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::user::nested::NestedAction;
    use node115_consensus::verification_primitives;
    use std::collections::{BTreeMap, BTreeSet};

    fn key(label: &str) -> [u8; 32] {
        action_wire::keccak256(label.as_bytes())
    }

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|&(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn the_action_is_cvalidator_change_profile() {
        let change = ProfileChange { name: Some("v".into()), commission_bps: Some(150), ..Default::default() };
        let action = change.action();
        assert_eq!(action.variant().index, 17);
        assert_eq!(action.variant().canonical_tag, ACTION_TAG);
        assert_eq!(action.variant().wire_name, "CValidatorAction");
        let body = action.encode(action_wire::user::ContainerMode::Map).unwrap();
        let NestedAction::CValidator(CValidator::ChangeProfile { name, commission_bps, node_ip, unjailed, .. }) =
            NestedAction::decode(&body).unwrap()
        else {
            panic!("not a profile change")
        };
        assert_eq!((name, commission_bps, node_ip, unjailed), (Some("v"), Some(150), None, false));
    }

    #[test]
    fn index_17_takes_the_l1_route_with_an_expiry() {
        assert!(!crate::send_signed::has_own_signer(17));
        let request = build_request(&key("w"), ChainSelector::Testnet, &ProfileChange::default(), 7, 1_000);
        assert_eq!(request.expires_after, Some(31_000));
        assert_eq!((request.nonce, request.vault_address), (7, None));
    }

    #[test]
    fn the_signature_recovers_to_the_wallet_over_the_l1_digest() {
        let curve = &verification_primitives().curve;
        let secret = key("wallet");
        let signer = crate::wallet::secret_key_to_address(&secret).unwrap();
        let change = ProfileChange {
            description: Some("d".into()),
            unjailed: true,
            disable_delegations: Some(false),
            signer: Some([9; 20]),
            ..Default::default()
        };
        for chain in [ChainSelector::Mainnet, ChainSelector::Testnet] {
            let request = build_request(&secret, chain, &change, 42, 5);
            let context = ActionContext { chain, nonce: 42, vault_address: None, expires_after: Some(30_005) };
            let body = change.action().encode(action_wire::user::ContainerMode::Map).unwrap();
            let record = request.signature.node_record();
            assert_eq!(context.recover_l1_signer(curve, &body, &record), Ok(signer));
            // Controls: another nonce, expiry, vault, chain or body gives another signer.
            let flipped = if chain == ChainSelector::Mainnet { ChainSelector::Testnet } else { ChainSelector::Mainnet };
            for other in [
                ActionContext { nonce: 43, ..context },
                ActionContext { expires_after: None, ..context },
                ActionContext { vault_address: Some([1; 20]), ..context },
                ActionContext { chain: flipped, ..context },
            ] {
                assert_ne!(other.recover_l1_signer(curve, &body, &record), Ok(signer));
            }
            let unjailed = ProfileChange { unjailed: false, ..change.clone() };
            let other_body = unjailed.action().encode(action_wire::user::ContainerMode::Map).unwrap();
            assert_ne!(context.recover_l1_signer(curve, &other_body, &record), Ok(signer));
        }
    }

    #[test]
    fn arguments_map_to_the_fields() {
        let mut flags = BTreeSet::new();
        flags.insert("unjailed".to_string());
        let change = from_values(
            &values(&[
                ("abci-state-fln", "/nonexistent"),
                ("name", "n"),
                ("description", "d"),
                ("disable-delegations", "true"),
                ("commission-bps", "25"),
                ("signer", "0x0101010101010101010101010101010101010101"),
            ]),
            &flags,
        )
        .unwrap();
        assert_eq!(
            change,
            ProfileChange {
                node_ip: None,
                name: Some("n".into()),
                description: Some("d".into()),
                unjailed: true,
                disable_delegations: Some(true),
                commission_bps: Some(25),
                signer: Some([1; 20]),
            }
        );
        let empty = from_values(&values(&[("abci-state-fln", "x")]), &BTreeSet::new()).unwrap();
        assert_eq!(empty, ProfileChange::default());
        assert!(from_values(&values(&[("disable-delegations", "True")]), &BTreeSet::new()).is_none());
        assert_eq!(
            from_values(&values(&[("node-ip", "8.8.4.4")]), &BTreeSet::new()).unwrap().node_ip,
            Some(Ipv4Addr::new(8, 8, 4, 4))
        );
    }

    #[test]
    fn the_node_ip_path_is_refused_before_signing() {
        let secret: String = key("w").iter().map(|b| format!("{b:02x}")).collect();
        let change = ProfileChange { node_ip: Some(Ipv4Addr::new(1, 2, 3, 4)), ..Default::default() };
        assert_eq!(run(Some(&secret), &change, ChainSelector::Mainnet), Err(NODE_IP_REFUSAL.to_string()));
        let line = run(Some(&secret), &ProfileChange::default(), ChainSelector::Mainnet).unwrap();
        assert!(line.starts_with("hl-node: change-validator-profile CValidatorAction signer=0x"), "{line}");
    }
}
