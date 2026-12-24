//! `approve-non-expiring-agent` (command tag 15, table index 13, case
//! `0x2ae556d`) up to the point where the target would send. Nothing here
//! opens a connection.
//!
//! Observed in #115 (research/work-items/RE-012-i3929-approve-non-expiring-agent):
//! the case loads the wallet (slot `0x64e73d8`, `0x564a410`), draws a new
//! agent key with `SigningKey::<Secp256k1>::random(&mut thread_rng())`
//! (`0x64e73f0` -> `0x5bb9730`, then `0x2e22690`), stores it big-endian at
//! executor `+0x3e0` and derives the agent wallet and address from it
//! (`0x64e1380`, `0x2ac9c40`, address at `+0x220`). It builds the agent name
//! `"publisher valid_forever"` (`0x2a8df90`), takes one nonce from
//! `0x15064f0`, and writes an ApproveAgent request (tag `0x87`, index 1)
//! inline: `signatureChainId` is the U256 42161 (`0xa4b1`) when the chain
//! byte is 3 (Mainnet), else 421614 (`0x66eee`). The record goes to the
//! request builder `0x38d9c60`. Index 1 is exempt (`0x36c3000` is false), so
//! `expires_after` stays `None`. The signer `0x36c5350` sends it to arm
//! `0x43d4ed0`, which checks chain, vault, nonce and expiry, hashes through
//! `0x46e2d60` -> `0x442e610` (the standalone ApproveAgent wrapper) and signs
//! with the wallet (`0x1588750`). After the send future resolves, the case
//! prints two warning lines through `std::io::_print`: `"Publisher wallet:\n{}\n"`
//! (template `0x436a37`) with the agent secret as 64 lowercase hex digits
//! (`<[u8; 32] as LowerHex>` `0x5bb8420`, no `#` so no `0x`), and
//! `"Publisher address:\n{}\n"` (template `0x432c18`) with the agent address
//! (`0x150d0c0`).

use std::fmt;

use action_wire::eip712::ChainSelector;
use action_wire::user::{UserAction, UserSignedAction};
use action_wire::Address;
use node115_base::limited_display::LimitedDisplay;

use crate::send_signed::{SignedRequest, next_nonce, sign_hash};

/// The 23 bytes `0x2a8df90` writes: 16 from `0x605d06`, then `"_forever"` at 15.
pub const AGENT_NAME: &str = "publisher valid_forever";

/// `cmp $0x3, %bpl; mov $0xa4b1; mov $0x66eee; cmove` at `0x2ae56d8`.
pub const fn signature_chain_id(chain: ChainSelector) -> u64 {
    match chain {
        ChainSelector::Mainnet => 0xa4b1,
        _ => 0x66eee,
    }
}

/// The U256 `signatureChainId` in native little-endian limbs: limb 0 is the
/// selected value, limbs 1..3 are zero (`0x108..0x120(%rsp)`).
pub fn signature_chain_id_le(chain: ChainSelector) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&signature_chain_id(chain).to_le_bytes());
    id
}

/// The action the case writes, with its one nonce.
pub fn action(agent_address: Address, nonce: u64) -> UserAction<'static> {
    UserAction::ApproveAgent { agent_address, agent_name: Some(AGENT_NAME), nonce }
}

/// The inline builder and arm `0x43d4ed0`. As with the staking builders, the
/// chain byte and nonce are copied into the action and vault and expiry stay
/// empty, so the arm's four checks pass.
pub fn build_request(
    secret: &[u8; 32],
    chain: ChainSelector,
    agent_address: Address,
    nonce: u64,
) -> SignedRequest {
    let action = action(agent_address, nonce);
    let signed = UserSignedAction { signature_chain_id_le: signature_chain_id_le(chain), chain, action };
    let signature = sign_hash(secret, &signed.signing_digest(None));
    SignedRequest {
        index: action.variant().index,
        nonce,
        vault_address: None,
        expires_after: None,
        signature,
    }
}

/// ecdsa 0.16.9 `SigningKey::random` (`0x2e22690`, `0x273fe80`): fill 32
/// bytes from the RNG until they are a nonzero scalar below the group order.
pub fn draw_secret(mut fill: impl FnMut(&mut [u8; 32])) -> [u8; 32] {
    loop {
        let mut bytes = [0u8; 32];
        fill(&mut bytes);
        if secp256k1::SecretKey::from_slice(&bytes).is_ok() {
            return bytes;
        }
    }
}

/// The entropy source. #115 draws from rand 0.8.5 `ThreadRng` (ChaCha12
/// seeded by the OS); this reads the OS generator directly, so `hl-node`
/// needs no new dependency. Only the uniform-bytes contract is kept.
pub fn os_fill(bytes: &mut [u8; 32]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(bytes))
        .expect("could not read OS entropy");
}

/// `<[u8; 32] as LowerHex>::fmt` (`0x5bb8420`) with no `#`: each byte as
/// `{:02x}` (template `0x459170`, digits `0x455d40`).
pub struct SecretHex<'a>(pub &'a [u8; 32]);

impl fmt::Display for SecretHex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The two warning lines (outer template `0x43460d`), wallet first.
pub fn publisher_lines(time: impl fmt::Display, program: &str, secret: &[u8; 32], address: Address) -> String {
    let address = crate::wallet::AddressDebug(address);
    format!(
        "{time} WARN >>> {program} @@ {}\n\n{time} WARN >>> {program} @@ {}\n\n",
        LimitedDisplay(format_args!("Publisher wallet:\n{}\n", SecretHex(secret))),
        LimitedDisplay(format_args!("Publisher address:\n{address}\n")),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The line `hl-node` prints on standard error where the target would send.
pub fn stop_line(request: &SignedRequest, signer: Address, agent: Address) -> String {
    format!(
        "hl-node: approve-non-expiring-agent approveAgent signer=0x{} agent=0x{} nonce={} r=0x{} s=0x{} v={}; not sent: networking is disabled offline",
        hex(&signer),
        hex(&agent),
        request.nonce,
        hex(&request.signature.r),
        hex(&request.signature.s),
        request.signature.v,
    )
}

/// What the case produces offline.
pub struct Outcome {
    pub stop_line: String,
    pub secret: [u8; 32],
    pub agent: Address,
}

/// The case, in the target's order: wallet, agent key, address, nonce,
/// signature. The publisher lines are printed by the caller.
pub fn run(key: Option<&str>, chain: ChainSelector) -> Outcome {
    let (secret, signer) = crate::wallet::load_signing_key(key);
    let agent_secret = draw_secret(os_fill);
    let agent = crate::wallet::secret_key_to_address(&agent_secret).expect("drawn key is a valid scalar");
    let request = build_request(&secret, chain, agent, next_nonce());
    Outcome { stop_line: stop_line(&request, signer, agent), secret: agent_secret, agent }
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::eip712::{self, Eip712FieldValue as Word};
    use action_wire::variants::ACTION_VARIANTS;
    use action_wire::ActionContext;
    use node115_consensus::verification_primitives;

    const CHAINS: [ChainSelector; 4] =
        [ChainSelector::Local, ChainSelector::Sandbox, ChainSelector::Testnet, ChainSelector::Mainnet];

    fn hex32(text: &str) -> [u8; 32] {
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    fn test_key(label: &str) -> [u8; 32] {
        action_wire::keccak256(label.as_bytes())
    }

    #[test]
    fn the_case_writes_approve_agent_with_the_publisher_name() {
        let action = action([7; 20], 5);
        assert_eq!(ACTION_VARIANTS[action.variant().index].canonical_tag, 0x87);
        assert_eq!(action.variant().index, 1);
        assert_eq!(AGENT_NAME.len(), 0x17);
        assert!(!crate::send_signed::is_not_exempt(1));
    }

    #[test]
    fn mainnet_signs_for_arbitrum_and_every_other_chain_for_arbitrum_sepolia() {
        assert_eq!(signature_chain_id(ChainSelector::Mainnet), 42161);
        for chain in [ChainSelector::Local, ChainSelector::Sandbox, ChainSelector::Testnet] {
            assert_eq!(signature_chain_id(chain), 421614);
        }
        let id = signature_chain_id_le(ChainSelector::Mainnet);
        assert_eq!(&id[..3], &[0xb1, 0xa4, 0]);
        assert!(id[3..].iter().all(|b| *b == 0));
    }

    /// The digest, written out from the standalone wrapper `0x442e610` type string.
    #[test]
    fn digest_follows_the_typed_data_of_the_wrapper() {
        for chain in CHAINS {
            let nonce = 1_700_000_000_123;
            let agent = [0x42; 20];
            let mut id = [0u8; 32];
            id[24..].copy_from_slice(&signature_chain_id(chain).to_be_bytes());
            let ty = "HyperliquidTransaction:ApproveAgent(string hyperliquidChain,address agentAddress,string agentName,uint64 nonce)";
            let words = vec![
                Word::String(chain.label()),
                Word::Address(agent),
                Word::String(AGENT_NAME),
                Word::Uint64(nonce),
            ];
            let expected = eip712::signing_digest(id, ty, &words);
            let signed = UserSignedAction {
                signature_chain_id_le: signature_chain_id_le(chain),
                chain,
                action: action(agent, nonce),
            };
            assert_eq!(signed.signing_digest(None), expected, "{chain:?}");
            // Controls: the staking chain ID 1 and another name give other digests.
            let mut one = [0u8; 32];
            one[31] = 1;
            assert_ne!(eip712::signing_digest(one, ty, &words), expected);
            let mut renamed = words.clone();
            renamed[2] = Word::String("publisher valid_until 1");
            assert_ne!(eip712::signing_digest(id, ty, &renamed), expected);
        }
    }

    #[test]
    fn requests_recover_to_the_wallet_and_pass_the_arm_checks() {
        let curve = &verification_primitives().curve;
        let secret = test_key("owner");
        let signer = crate::wallet::secret_key_to_address(&secret).unwrap();
        let agent = crate::wallet::secret_key_to_address(&test_key("agent")).unwrap();
        for chain in CHAINS {
            let nonce = 1_700_000_000_000;
            let request = build_request(&secret, chain, agent, nonce);
            assert_eq!((request.index, request.nonce, request.vault_address, request.expires_after), (1, nonce, None, None));
            let record = request.signature.node_record();
            let context = ActionContext { chain, nonce, vault_address: None, expires_after: None };
            let signed = UserSignedAction { signature_chain_id_le: signature_chain_id_le(chain), chain, action: action(agent, nonce) };
            assert_eq!(signed.recover_signer(&context, curve, &record, None), Ok(signer));
            for bad in [
                ActionContext { nonce: nonce + 1, ..context },
                ActionContext { expires_after: Some(1), ..context },
                ActionContext { vault_address: Some([1; 20]), ..context },
            ] {
                assert!(signed.recover_signer(&bad, curve, &record, None).is_err());
            }
            let other = UserSignedAction { action: action([0x99; 20], nonce), ..signed };
            assert_ne!(other.recover_signer(&context, curve, &record, None), Ok(signer));
            let other = UserSignedAction { signature_chain_id_le: crate::user_signed_cli::SIGNATURE_CHAIN_ID_LE, ..signed };
            assert_ne!(other.recover_signer(&context, curve, &record, None), Ok(signer));
        }
    }

    /// A scripted source: the zero scalar and all-0xff (above the order)
    /// are rejected, the third value is kept.
    #[test]
    fn the_draw_rejects_zero_and_out_of_range_scalars() {
        let mut ok = [0u8; 32];
        ok[31] = 1;
        let mut script = vec![[0; 32], [0xff; 32], ok];
        assert_eq!(draw_secret(|bytes| *bytes = script.remove(0)), ok);
        assert!(script.is_empty());
        // The order n itself is rejected; n - 1 is kept.
        let n = hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let mut below = n;
        below[31] -= 1;
        let mut script = vec![n, below];
        assert_eq!(draw_secret(|bytes| *bytes = script.remove(0)), below);
        // Two real draws differ and are valid keys.
        let a = draw_secret(os_fill);
        let b = draw_secret(os_fill);
        assert_ne!(a, b);
        assert!(crate::wallet::secret_key_to_address(&a).is_ok());
    }

    #[test]
    fn publisher_lines_follow_the_two_templates() {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let address = crate::wallet::secret_key_to_address(&secret).unwrap();
        let text = publisher_lines("2026-12-24T00:00:00.000Z", "hl-node", &secret, address);
        assert_eq!(
            text,
            format!(
                "2026-12-24T00:00:00.000Z WARN >>> hl-node @@ Publisher wallet:\n{}1\n\n\n\
                 2026-12-24T00:00:00.000Z WARN >>> hl-node @@ Publisher address:\n0x7e5f4552091a69125d5dfcb7b8c2659029395bdf\n\n\n",
                "0".repeat(63)
            )
        );
    }
}
