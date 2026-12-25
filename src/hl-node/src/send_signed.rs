//! `send-signed-action` (command case `0x2ae50d4`) up to the point where the
//! target would send. Nothing here opens a connection: the request is built
//! and signed, and the caller stops.
//!
//! Observed in #115 (research/work-items/RE-012-i11358-send-signed-action):
//! the case loads the wallet (`0x564a410`), reads the action with
//! `serde_json::from_str` (`0x1d77ef0`, the `Action` reader `0x2bd34f0`,
//! error niche `0xe2`), unwraps it with `"could not parse action"`
//! (`0x2ac9cb0`), and passes the action, `nonce: None`, `vault_address: None`,
//! the wallet and the chain byte to the request builder `0x38d9c60`. The
//! builder takes the nonce from `0x15064f0`, sets `expires_after` to now plus
//! 30 s when `0x36c3000` says the action is not exempt, and signs through
//! `0x36c5350`. Its L1 route `0x36aaf10` hashes the MessagePack body with the
//! connection ID and the `Agent` struct (`0x36aa9a0`, `0x46e1cb0`) and signs
//! the digest with the wallet (`0x1588750`, `v = recovery id + 27`).

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use action_wire::eip712::ChainSelector;
use action_wire::variants::{ACTION_TAG_BASE, ACTION_VARIANTS};
use action_wire::{Address, SigningRoute, rmp_signable};
use secp256k1::{Message, Secp256k1, SecretKey};

/// `add r12, 0x7530` at `0x38d9d98`.
pub const EXPIRY_MS: u64 = 30_000;

/// `0x493e0` at `0x15065ca` and `0x15065d5`: a counter more than five
/// minutes behind the clock is moved to the clock.
pub const NONCE_WINDOW_MS: u64 = 300_000;

/// The clock as `0x15064f0`, `0x150bf10` and `0x38d9c60` read it: Utc::now
/// (`0x1629690`) in milliseconds, negative values as 0 (`cmovg`).
pub fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

/// The nonce source `0x15064f0`. The counter is the LazyLock at `0x64efcf0`
/// (Once `0x64efcf8`); its initializer `0x150bf10` stores the clock.
pub struct NonceGenerator {
    next: AtomicU64,
}

impl NonceGenerator {
    pub const fn starting_at(now_ms: u64) -> Self {
        Self { next: AtomicU64::new(now_ms) }
    }

    /// `lock xadd` 1 (`0x150650a`). If the value plus the window (saturating,
    /// `0x15065ca..0x15065e3`) is below the clock, raise the counter to the
    /// clock with a compare-exchange loop (`0x1506610..0x1506623`) and take
    /// the next value with a second `lock xadd` (`0x1506638`).
    pub fn next(&self, now_ms: u64) -> u64 {
        let nonce = self.next.fetch_add(1, Ordering::SeqCst);
        if nonce.saturating_add(NONCE_WINDOW_MS) >= now_ms {
            return nonce;
        }
        self.next.fetch_max(now_ms, Ordering::SeqCst);
        self.next.fetch_add(1, Ordering::SeqCst)
    }

    pub fn peek(&self) -> u64 {
        self.next.load(Ordering::SeqCst)
    }
}

static NONCES: LazyLock<NonceGenerator> = LazyLock::new(|| NonceGenerator::starting_at(now_ms()));

/// One nonce of the process-wide generator.
pub fn next_nonce() -> u64 {
    NONCES.next(now_ms())
}

/// `Action::is_not_exempt` (`0x36c3000`, table `0x79acd0`): false for the 20
/// user-signed variants, true for every other index, MultiSig included.
pub fn is_not_exempt(index: usize) -> bool {
    !matches!(SigningRoute::for_tag(ACTION_TAG_BASE + index as u64, false), Some(SigningRoute::User))
}

/// The 21 entries of the `0x36c5350` table (`0x79b290`) that select an arm
/// instead of the L1 pad `0x36c5382`: the exempt variants and MultiSig (52).
/// AgentSendAsset (81) takes the pad here.
pub fn has_own_signer(index: usize) -> bool {
    index == 52 || !is_not_exempt(index)
}

/// `0x38d9cbe..0x38d9da5`: an action that is not exempt expires 30 s after the
/// clock; the addition wraps (`add`, no check).
pub fn expires_after(index: usize, now_ms: u64) -> Option<u64> {
    is_not_exempt(index).then(|| now_ms.wrapping_add(EXPIRY_MS))
}

/// `serde_json::from_str::<Action>(..).expect("could not parse action")`
/// (`0x1d77ef0`, `0x2ac9cb0`, hl_node.rs:214:56).
pub fn parse_action(json: &str) -> node115_alt_trading_action_deserialize::Action {
    serde_json::from_str(json).expect("could not parse action")
}

/// The index of a parsed action, from its `type` tag (the internally tagged
/// form; a sequence carries the tag first).
pub fn action_index(json: &str) -> Option<usize> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let tag = match &value {
        serde_json::Value::Object(map) => map.get("type")?,
        serde_json::Value::Array(items) => items.first()?,
        _ => return None,
    };
    let tag = tag.as_str()?;
    ACTION_VARIANTS.iter().find(|v| v.wire_name == tag).map(|v| v.index)
}

/// The MessagePack body of the three unit actions, which go through the unit
/// serializer `0x2610750`: a one-entry map `{"type": wire name}`
/// (RE-005-node115-action-named-wire rows 0, 5 and 72). The bodies of the
/// other actions are not built from JSON in this reconstruction.
pub fn unit_body(index: usize) -> Option<Vec<u8>> {
    if ACTION_VARIANTS[index].unit_struct().is_none() {
        return None;
    }
    let wire = ACTION_VARIANTS[index].wire_name.as_bytes();
    debug_assert!(wire.len() < 32);
    let mut body = vec![0x81, 0xa4];
    body.extend_from_slice(b"type");
    body.push(0xa0 | wire.len() as u8);
    body.extend_from_slice(wire);
    Some(body)
}

/// The signature the wallet signer `0x1588750` gives: `r` and `s` big
/// endian here, `v` is the recovery id plus 27 (`add r14b, 0x1b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub v: u8,
}

impl Signature {
    /// The 65-byte record of the recovery wrapper `0x1536a90`: `r` and `s`
    /// little endian, then `v`.
    pub fn node_record(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..32].copy_from_slice(&self.r);
        out[..32].reverse();
        out[32..64].copy_from_slice(&self.s);
        out[32..64].reverse();
        out[64] = self.v;
        out
    }
}

/// Sign a 32-byte digest with the wallet key: RFC 6979 ECDSA on secp256k1
/// with a low `s`, as k256 and libsecp256k1 both do.
pub fn sign_hash(secret: &[u8; 32], digest: &[u8; 32]) -> Signature {
    let key = SecretKey::from_slice(secret).expect("invalid wallet key");
    let (id, compact) = Secp256k1::signing_only()
        .sign_ecdsa_recoverable(&Message::from_digest(*digest), &key)
        .serialize_compact();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&compact[..32]);
    s.copy_from_slice(&compact[32..]);
    Signature { r, s, v: 27 + id.to_i32() as u8 }
}

/// The request record that `0x38d9c60` returns (0x168 bytes in the target:
/// expiry at +0/+8, action at +0x10, signature at +0x100, nonce at +0x148,
/// vault address at +0x150).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRequest {
    pub index: usize,
    pub nonce: u64,
    pub vault_address: Option<Address>,
    pub expires_after: Option<u64>,
    pub signature: Signature,
}

/// Why the reconstruction stops before it has a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unsigned {
    /// `0x36c5350` sends these through their own signer arm (20 user-signed
    /// variants and MultiSig); those arms are not reconstructed.
    OwnSigner(&'static str),
    /// An L1 action whose MessagePack body is not built from JSON here.
    NoBody(&'static str),
}

/// The L1 route of `0x36c5350` (`0x36aaf10`): the `Agent` digest over the
/// body and context, signed with the wallet.
pub fn sign_l1(
    secret: &[u8; 32],
    chain: ChainSelector,
    body: &[u8],
    nonce: u64,
    vault_address: Option<Address>,
    expires_after: Option<u64>,
) -> Signature {
    let digest = rmp_signable::signing_digest(chain, body, nonce, vault_address, expires_after);
    sign_hash(secret, &digest)
}

/// `0x38d9c60` with `nonce: None` and `vault_address: None`, as the command
/// passes them. The clock and nonce are inputs so tests fix them.
pub fn build_request(
    secret: &[u8; 32],
    chain: ChainSelector,
    index: usize,
    nonce: u64,
    now_ms: u64,
) -> Result<SignedRequest, Unsigned> {
    let name = ACTION_VARIANTS[index].wire_name;
    if has_own_signer(index) {
        return Err(Unsigned::OwnSigner(name));
    }
    let body = unit_body(index).ok_or(Unsigned::NoBody(name))?;
    Ok(sign_body(secret, chain, index, &body, nonce, now_ms))
}

/// `build_request` for a parsed action: the unit bodies, or the named
/// MessagePack of a payload that `crate::l1_action_body` covers.
pub fn build_request_for(
    secret: &[u8; 32],
    chain: ChainSelector,
    action: &node115_alt_trading_action_deserialize::Action,
    index: usize,
    nonce: u64,
    now_ms: u64,
) -> Result<SignedRequest, Unsigned> {
    let name = ACTION_VARIANTS[index].wire_name;
    if has_own_signer(index) {
        return Err(Unsigned::OwnSigner(name));
    }
    let body = unit_body(index)
        .or_else(|| crate::l1_action_body::encode(action))
        .ok_or(Unsigned::NoBody(name))?;
    Ok(sign_body(secret, chain, index, &body, nonce, now_ms))
}

fn sign_body(
    secret: &[u8; 32],
    chain: ChainSelector,
    index: usize,
    body: &[u8],
    nonce: u64,
    now_ms: u64,
) -> SignedRequest {
    let expires_after = expires_after(index, now_ms);
    let signature = sign_l1(secret, chain, body, nonce, None, expires_after);
    SignedRequest { index, nonce, vault_address: None, expires_after, signature }
}

/// Format a 32-byte big-endian U256 as `#115` `0x2631490` -> `0x2eabb50` (`r8d = 1`):
/// `"0x0"` for all-zero, otherwise `"0x"` followed by lowercase hex with leading zero
/// bytes and any leading zero nibble stripped.
pub fn format_u256_hex(be: &[u8; 32]) -> String {
    let Some(first) = be.iter().position(|&b| b != 0) else {
        return "0x0".to_owned();
    };
    let mut out = String::with_capacity(2 + (32 - first) * 2);
    out.push_str("0x");
    let lead = be[first];
    if lead < 0x10 {
        out.push_str(&format!("{lead:x}"));
    } else {
        out.push_str(&format!("{lead:02x}"));
    }
    for &b in &be[first + 1..] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Format a 20-byte address as `#115` `0x26310e0` -> `0x2eabb50` (`r8d = 0`):
/// `"0x"` followed by 40 fixed lowercase hex digits.
pub fn format_address_hex(addr: &Address) -> String {
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for &b in addr {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

impl SignedRequest {
    /// Serialize this signed request using the exact `#115` `0x2d3dd50` JSON field order
    /// (`signature`, optional `vaultAddress`, `action`, optional `isFrontend` when true,
    /// `nonce`, optional `expiresAfter`) and `0x2dd2fa0`/`0x2631490`/`0x26310e0` encoding.
    pub fn to_json_with_action(&self, action_json: &str, is_frontend: bool) -> String {
        let mut out = String::with_capacity(256 + action_json.len());
        out.push_str(r#"{"signature":{"r":""#);
        out.push_str(&format_u256_hex(&self.signature.r));
        out.push_str(r#"","s":""#);
        out.push_str(&format_u256_hex(&self.signature.s));
        out.push_str(r#"","v":"#);
        out.push_str(&self.signature.v.to_string());
        out.push('}');
        if let Some(vault) = &self.vault_address {
            out.push_str(r#","vaultAddress":""#);
            out.push_str(&format_address_hex(vault));
            out.push('"');
        }
        out.push_str(r#","action":"#);
        out.push_str(action_json);
        if is_frontend {
            out.push_str(r#","isFrontend":true"#);
        }
        out.push_str(r#","nonce":"#);
        out.push_str(&self.nonce.to_string());
        if let Some(exp) = self.expires_after {
            out.push_str(r#","expiresAfter":"#);
            out.push_str(&exp.to_string());
        }
        out.push('}');
        out
    }

    /// Serialize a unit-action signed request (`0x2bd0ef0` -> `0x2610660`,
    /// `noop` / `claimRewards` / `agentEnableDexAbstraction`) to exact `#115` JSON.
    pub fn to_unit_json(&self, is_frontend: bool) -> Option<String> {
        let variant = ACTION_VARIANTS.get(self.index)?;
        variant.unit_struct()?;
        let action_json = format!(r#"{{"type":"{}"}}"#, variant.wire_name);
        Some(self.to_json_with_action(&action_json, is_frontend))
    }
}

/// Post a `#115` signed request JSON body to a loopback `/exchange` endpoint using the
/// reconstructed `#115` `HttpClient` (`0x15a02d0` / `0x2ae7fd0` / `hyper-fork` override).
/// `HttpClient` enforces loopback-only targets and offline DNS resolution.
#[cfg(target_os = "linux")]
pub async fn post_local_exchange(
    client: &crate::http_client::HttpClient,
    url: &str,
    request: &SignedRequest,
    action_json: &str,
    is_frontend: bool,
) -> Result<String, crate::http_client::HttpClientError> {
    let body = request.to_json_with_action(action_json, is_frontend);
    client.post_json(url, &body).await
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The line `hl-node` prints on standard error where the target would send.
pub fn stop_line(request: &SignedRequest, signer: Address) -> String {
    format!(
        "hl-node: send-signed-action {} signer=0x{} nonce={} expires_after={} r=0x{} s=0x{} v={}; not sent: networking is disabled offline",
        ACTION_VARIANTS[request.index].wire_name,
        hex(&signer),
        request.nonce,
        request.expires_after.map_or("none".to_string(), |t| t.to_string()),
        hex(&request.signature.r),
        hex(&request.signature.s),
        request.signature.v,
    )
}

/// The chain byte the executor keeps at `+0x1e8` and passes in `edx`.
pub fn selector(chain: global_constants::ChainName) -> ChainSelector {
    use global_constants::ChainName;
    match chain {
        ChainName::Local => ChainSelector::Local,
        ChainName::Sandbox => ChainSelector::Sandbox,
        ChainName::Testnet => ChainSelector::Testnet,
        ChainName::Mainnet => ChainSelector::Mainnet,
    }
}

/// The case, in the target's order: wallet, action, nonce, clock, signature.
/// `Ok` is the line printed where the target would send; `Err` says why no
/// signature was made. Either way nothing is sent.
pub fn run(key: Option<&str>, action: &str, chain: ChainSelector) -> Result<String, String> {
    let (secret, signer) = crate::wallet::load_signing_key(key);
    let parsed = parse_action(action);
    let index = action_index(action).expect("a parsed action has a type");
    let nonce = next_nonce();
    let now = now_ms();
    match build_request_for(&secret, chain, &parsed, index, nonce, now) {
        Ok(request) => Ok(stop_line(&request, signer)),
        Err(Unsigned::OwnSigner(name)) => Err(format!(
            "hl-node: send-signed-action {name}: its signer arm in 0x36c5350 is not reconstructed; nothing was signed or sent"
        )),
        Err(Unsigned::NoBody(name)) => Err(format!(
            "hl-node: send-signed-action {name}: its MessagePack body is not built from JSON in this reconstruction; nothing was signed or sent"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::ActionContext;
    use node115_consensus::verification_primitives;

    /// A key made for this test only.
    fn test_key(label: &str) -> [u8; 32] {
        action_wire::keccak256(label.as_bytes())
    }

    #[test]
    fn nonces_count_up_inside_the_window() {
        let nonces = NonceGenerator::starting_at(1_000_000);
        assert_eq!(nonces.next(1_000_000), 1_000_000);
        assert_eq!(nonces.next(1_000_000), 1_000_001);
        // A counter ahead of the clock keeps counting.
        assert_eq!(nonces.next(0), 1_000_002);
        // Exactly five minutes behind is still inside the window.
        assert_eq!(nonces.next(1_000_003 + NONCE_WINDOW_MS), 1_000_003);
    }

    #[test]
    fn a_stale_counter_moves_to_the_clock() {
        let nonces = NonceGenerator::starting_at(1_000);
        let now = 1_000 + NONCE_WINDOW_MS + 1;
        assert_eq!(nonces.next(now), now);
        assert_eq!(nonces.peek(), now + 1);
        assert_eq!(nonces.next(now), now + 1);
    }

    #[test]
    fn the_window_saturates_at_the_top() {
        let nonces = NonceGenerator::starting_at(u64::MAX - 1);
        assert_eq!(nonces.next(u64::MAX), u64::MAX - 1);
    }

    /// The 20 indices whose entry of the table `0x79acd0` is `0x36c3025`
    /// (return false); every other entry is `0x36c3024` (return true).
    const EXEMPT: [usize; 20] =
        [1, 11, 29, 34, 40, 48, 49, 50, 51, 53, 54, 61, 62, 63, 69, 73, 75, 76, 77, 85];

    #[test]
    fn own_signer_arms_match_the_target_table() {
        let arms: Vec<usize> = (0..92).filter(|&i| has_own_signer(i)).collect();
        assert_eq!(arms, [1, 11, 29, 34, 40, 48, 49, 50, 51, 52, 53, 54, 61, 62, 63, 69, 73, 75, 76, 77, 85]);
    }

    #[test]
    fn exemption_matches_the_target_table() {
        for index in 0..92 {
            assert_eq!(is_not_exempt(index), !EXEMPT.contains(&index), "index {index}");
            let expiry = expires_after(index, 1_700_000_000_000);
            assert_eq!(expiry.is_none(), EXEMPT.contains(&index));
            if let Some(t) = expiry {
                assert_eq!(t, 1_700_000_030_000);
            }
        }
        assert_eq!(expires_after(0, u64::MAX), Some(EXPIRY_MS - 1));
    }

    /// Digests the target's recovery path gave for the unit bodies
    /// (named.tsv, standalone column; nonce 0x0123456789abcdef; case 0 has
    /// chain Local and no suffix, case 3 chain Mainnet, vault 0x03 x 20,
    /// expiry 123).
    #[test]
    fn unit_bodies_and_digests_match_the_named_wire_rows() {
        let named = include_str!("../../../research/work-items/RE-005-node115-action-named-wire/named.tsv");
        let mut rows = 0;
        for index in [0usize, 5, 72] {
            let body = unit_body(index).unwrap();
            for row in named.lines().filter(|row| row.starts_with(&format!("{index}\t"))) {
                let cols: Vec<&str> = row.split('\t').collect();
                assert_eq!(cols[4], hex(&body), "index {index}");
                let (chain, vault, expiry) = match cols[2] {
                    "0" => (ChainSelector::Local, None, None),
                    "3" => (ChainSelector::Mainnet, Some([3u8; 20]), Some(123)),
                    case => panic!("case {case}"),
                };
                let digest = rmp_signable::signing_digest(chain, &body, 0x0123456789abcdef, vault, expiry);
                assert_eq!(cols[5], hex(&digest), "index {index} case {}", cols[2]);
                rows += 1;
            }
        }
        assert_eq!(rows, 6);
        for index in (0..92).filter(|i| ![0, 5, 72].contains(i)) {
            assert_eq!(unit_body(index), None);
        }
    }

    #[test]
    fn signed_requests_recover_to_the_wallet() {
        let curve = &verification_primitives().curve;
        let chains = [ChainSelector::Local, ChainSelector::Sandbox, ChainSelector::Testnet, ChainSelector::Mainnet];
        for (n, label) in ["one", "two", "three"].iter().enumerate() {
            let secret = test_key(label);
            let signer = crate::wallet::secret_key_to_address(&secret).unwrap();
            for chain in chains {
                for index in [0usize, 5, 72] {
                    let nonce = 1_700_000_000_000 + n as u64;
                    let request = build_request(&secret, chain, index, nonce, 1_700_000_000_000).unwrap();
                    assert_eq!(request.expires_after, Some(1_700_000_030_000));
                    assert!(matches!(request.signature.v, 27 | 28));
                    let context = ActionContext { chain, nonce, vault_address: None, expires_after: request.expires_after };
                    let body = unit_body(index).unwrap();
                    let record = request.signature.node_record();
                    assert_eq!(context.recover_l1_signer(curve, &body, &record), Ok(signer));
                    // Controls: another nonce, chain, expiry or body gives another signer.
                    let other = ActionContext { nonce: nonce + 1, ..context };
                    assert_ne!(other.recover_l1_signer(curve, &body, &record), Ok(signer));
                    let other = ActionContext { expires_after: None, ..context };
                    assert_ne!(other.recover_l1_signer(curve, &body, &record), Ok(signer));
                    let flipped = if chain == ChainSelector::Mainnet { ChainSelector::Testnet } else { ChainSelector::Mainnet };
                    let other = ActionContext { chain: flipped, ..context };
                    assert_ne!(other.recover_l1_signer(curve, &body, &record), Ok(signer));
                    let other_body = unit_body(if index == 0 { 5 } else { 0 }).unwrap();
                    assert_ne!(context.recover_l1_signer(curve, &other_body, &record), Ok(signer));
                }
            }
        }
    }

    #[test]
    fn signing_is_deterministic_and_low_s() {
        let secret = test_key("deterministic");
        let digest = action_wire::keccak256(b"digest");
        let a = sign_hash(&secret, &digest);
        assert_eq!(a, sign_hash(&secret, &digest));
        // s <= n/2: the top byte of n/2 is 0x7f.
        assert!(a.s[0] <= 0x7f);
    }

    #[test]
    fn other_routes_and_bodies_stop_before_signing() {
        let secret = test_key("routes");
        for index in 0..92 {
            let result = build_request(&secret, ChainSelector::Testnet, index, 1, 2);
            let name = ACTION_VARIANTS[index].wire_name;
            match index {
                0 | 5 | 72 => assert!(result.is_ok()),
                i if EXEMPT.contains(&i) || i == 52 => {
                    assert_eq!(result, Err(Unsigned::OwnSigner(name)))
                }
                _ => assert_eq!(result, Err(Unsigned::NoBody(name))),
            }
        }
    }

    #[test]
    fn action_index_reads_the_tag() {
        assert_eq!(action_index(r#"{"type":"noop"}"#), Some(0));
        assert_eq!(action_index(r#"{"type":"claimRewards"}"#), Some(5));
        assert_eq!(action_index(r#"{"type":"VoteGlobalAction"}"#), Some(20));
        assert_eq!(action_index(r#"{"type":"nope"}"#), None);
        assert_eq!(action_index("[]"), None);
    }

    #[test]
    #[should_panic(expected = "could not parse action")]
    fn a_bad_action_panics_with_the_target_message() {
        parse_action(r#"{"type":"noop"} x"#);
    }
}
