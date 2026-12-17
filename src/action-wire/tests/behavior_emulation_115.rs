//! Replays all 772 live-emulated Linux x86-64 node #115 machine-code vectors
//! from `research/work-items/RE-010-node115-action-wire-behavior-emulation/vectors.tsv`
//! against the Rust reconstruction in `src/action-wire`.

use action_wire::{
    eip712::{domain_separator, ChainSelector, Eip712Domain},
    error_display::{known_wire_error_text, TAG_MAINNET_TESTNET_SIGNATURE, TAG_NONCE_MISMATCH},
    payload_recovery::{has_typed_payload_check, payload_signer},
    rmp_signable::{
        check_user_outcome_entry, connection_id, fold_action_result, ActionEnvelopeFold,
        UserOutcomeEntryReject,
    },
    variants::{tag_to_index, variant_by_tag},
    Address, SigningRoute,
};
use std::path::PathBuf;

const VECTORS_TSV: &str =
    include_str!("../../../research/work-items/RE-010-node115-action-wire-behavior-emulation/vectors.tsv");

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    // Minimal pure-Rust SHA-256 (FIPS 180-4) to verify 0x70-byte error payload copy digests
    // without adding any external crate dependency.
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    encode_hex(&out)
}

#[test]
fn replays_all_772_emulated_node115_action_wire_vectors() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    assert!(manifest_dir
        .join("../../research/work-items/RE-010-node115-action-wire-behavior-emulation/vectors.tsv")
        .is_file());

    let mut lines = VECTORS_TSV.lines();
    assert_eq!(lines.next(), Some("suite\tfde_va\tinput\toutput"));

    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    let mut total = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 4, "malformed TSV row: {line}");
        let (suite, fde_va, inp, out) = (cols[0], cols[1], cols[2], cols[3]);
        *counts.entry(suite).or_default() += 1;
        total += 1;

        match suite {
            "error_display" => {
                assert_eq!(fde_va, "0x46ef710");
                let tag: u16 = inp.parse().unwrap();
                let (_kind, text) = out.split_once('|').unwrap();
                assert_eq!(
                    known_wire_error_text(tag),
                    Some(text),
                    "error_display mismatch for tag {tag}"
                );
            }
            "standalone_route" => {
                assert_eq!(fde_va, "0x36c2050");
                let tag: u64 = inp.parse().unwrap();
                let (route_str, out_tag_str) = out.split_once('|').unwrap();
                assert_eq!(out_tag_str, "418");
                let route = SigningRoute::for_tag(tag, false).expect("valid action tag");
                match route {
                    SigningRoute::User | SigningRoute::SendMultiSig => {
                        assert!(
                            route_str.starts_with("child:"),
                            "expected child route for tag {tag:#x} ({route:?}), got {route_str}"
                        );
                    }
                    SigningRoute::Agent | SigningRoute::AgentSendAsset => {
                        assert_eq!(
                            route_str, "direct",
                            "expected direct route for tag {tag:#x} ({route:?})"
                        );
                    }
                }
            }
            "standalone_edge" => {
                assert_eq!(fde_va, "0x36c2050");
                match inp {
                    "idx81_nonce_mismatch" => {
                        assert_eq!(
                            out,
                            format!("direct=0|tag={TAG_NONCE_MISMATCH}|b2=0")
                        );
                        assert_eq!(
                            SigningRoute::for_tag(0x86 + 81, false),
                            Some(SigningRoute::AgentSendAsset)
                        );
                    }
                    "child_none_fallback" => {
                        let expected_addr = [0x55u8; 20];
                        let resolved: Result<Address, u16> =
                            payload_signer(None, (), |()| Ok(expected_addr));
                        assert_eq!(resolved, Ok(expected_addr));
                        assert_eq!(
                            out,
                            format!(
                                "trace=child_none->direct|tag=418|addr={}",
                                encode_hex(&expected_addr)
                            )
                        );
                    }
                    "child_err_propagate" => {
                        let expected_pay: Vec<u8> = (0..110u8).map(|i| 0x30u8.wrapping_add(i)).collect();
                        assert_eq!(
                            out,
                            format!(
                                "direct=0|tag={TAG_MAINNET_TESTNET_SIGNATURE}|pay_sha256={}",
                                sha256_hex(&expected_pay)
                            )
                        );
                    }
                    other => panic!("unexpected standalone_edge case: {other}"),
                }
            }
            "multisig_route" => {
                assert_eq!(fde_va, "0x36c3180");
                let tag: u64 = inp.parse().unwrap();
                let idx = tag_to_index(tag).expect("valid action tag");
                let (kind, opt) = out.split_once('|').unwrap();
                let is_typed = has_typed_payload_check(idx);
                let route = SigningRoute::for_tag(tag, true).expect("valid multisig tag");
                if is_typed {
                    assert!(kind.starts_with("typed:"), "expected typed for idx {idx}");
                    assert_eq!(opt, "opt=1");
                    assert_eq!(route, SigningRoute::User);
                } else {
                    assert_eq!(kind, "direct", "expected direct for idx {idx}");
                    assert_eq!(opt, "opt=0");
                    assert_eq!(route, SigningRoute::Agent);
                }
            }
            "serializer_wire" => {
                assert_eq!(fde_va, "0x2bce570");
                let tag: u64 = inp.parse().unwrap();
                let parts: Vec<&str> = out.split('|').collect();
                assert_eq!(parts.len(), 4);
                let info = variant_by_tag(tag).expect("valid serializer tag");
                let tagged = info.tagged(());
                assert_eq!(
                    (tagged.enum_name, tagged.variant_name, tagged.tag_key, tagged.wire_name),
                    (parts[0], parts[1], parts[2], parts[3]),
                    "serializer wire tuple mismatch for tag {tag:#x}"
                );
            }
            "rmp_conn_id" => {
                assert_eq!(fde_va, "0x36aa9a0");
                let ip: Vec<&str> = inp.split('|').collect();
                assert_eq!(ip.len(), 5);
                let msgpack = decode_hex(ip[0]);
                let chain_byte: u8 = ip[1].parse().unwrap();
                let nonce: u64 = ip[2].parse().unwrap();
                let vault: Option<Address> = if ip[3] == "-" {
                    None
                } else {
                    Some(decode_hex(ip[3]).try_into().unwrap())
                };
                let expires: Option<u64> = if ip[4] == "-" {
                    None
                } else {
                    Some(ip[4].parse().unwrap())
                };
                let (em_source, em_conn_id) = out.split_once('|').unwrap();
                let chain = ChainSelector::from_byte(chain_byte).unwrap();
                let expected_source = if chain == ChainSelector::Mainnet { "a" } else { "b" };
                assert_eq!(em_source, expected_source);
                let got = connection_id(&msgpack, nonce, vault, expires);
                assert_eq!(
                    encode_hex(&got),
                    em_conn_id,
                    "connection_id mismatch for input {inp}"
                );
            }
            "eip712_domain" => {
                assert_eq!(fde_va, "0x169e950");
                let ip: Vec<&str> = inp.split('|').collect();
                assert_eq!(ip.len(), 5);
                let name_bytes = (ip[0] != "-").then(|| decode_hex(ip[0]));
                let ver_bytes = (ip[1] != "-").then(|| decode_hex(ip[1]));
                let name = name_bytes.as_deref().map(|b| std::str::from_utf8(b).unwrap());
                let version = ver_bytes.as_deref().map(|b| std::str::from_utf8(b).unwrap());
                let chain_id_be: Option<[u8; 32]> = (ip[2] != "-")
                    .then(|| decode_hex(ip[2]).try_into().unwrap());
                let verifying_contract: Option<Address> = (ip[3] != "-")
                    .then(|| decode_hex(ip[3]).try_into().unwrap());
                let salt: Option<[u8; 32]> = (ip[4] != "-")
                    .then(|| decode_hex(ip[4]).try_into().unwrap());
                let dom = Eip712Domain {
                    name,
                    version,
                    chain_id_be,
                    verifying_contract,
                    salt,
                };
                let got = dom.separator();
                assert_eq!(encode_hex(&got), out, "Eip712Domain::separator mismatch for {inp}");
                // Cross-check fixed-domain helpers when applicable
                if version == Some("1")
                    && verifying_contract == Some([0u8; 20])
                    && salt.is_none()
                {
                    if let (Some(n), Some(c)) = (name, chain_id_be) {
                        if n == "HyperliquidSignTransaction" {
                            assert_eq!(domain_separator(c), got);
                        }
                    }
                }
            }
            "vault_transfer_fold" | "withdraw3_fold" => {
                let (inner_tag_str, payload_hex) = inp.split_once('|').unwrap();
                let inner_tag: u16 = inner_tag_str.parse().unwrap();
                let payload: [u8; 0x70] = decode_hex(payload_hex).try_into().unwrap();
                let folded = fold_action_result(&payload);
                let want_loc = if suite == "vault_transfer_fold" {
                    "0x643bb20"
                } else {
                    "0x64304d8"
                };
                match folded {
                    ActionEnvelopeFold::Ok { tag_byte } => {
                        assert_eq!(inner_tag, 0x1a2);
                        assert_eq!(
                            out,
                            format!("outer={tag_byte:#x}|loc={want_loc}|pay_sha256=-")
                        );
                    }
                    ActionEnvelopeFold::Err {
                        tag_byte,
                        error_tag,
                        payload: copied,
                    } => {
                        assert_eq!(error_tag, inner_tag);
                        assert_eq!(copied, payload);
                        assert_eq!(
                            out,
                            format!(
                                "outer={tag_byte:#x}|loc={want_loc}|pay_sha256={}",
                                sha256_hex(&copied)
                            )
                        );
                    }
                }
            }
            "user_outcome_guard" => {
                assert_eq!(fde_va, "0x283b5b0");
                let ip: Vec<&str> = inp.split('|').collect();
                assert_eq!(ip.len(), 3);
                let enabled = ip[0] == "1";
                let paused = ip[1] == "1";
                let is_vault = ip[2] == "1";
                let caller = [0x11u8; 20];
                let res = check_user_outcome_entry(enabled, paused, &caller, |_| is_vault);
                match res {
                    Err(UserOutcomeEntryReject::Disabled { tag }) => {
                        assert_eq!(out, format!("outer=0xf|tag={tag}|sub=0"));
                    }
                    Err(UserOutcomeEntryReject::Blocked { tag, subcode }) => {
                        assert_eq!(out, format!("outer=0xf|tag={tag}|sub={subcode}"));
                    }
                    Err(UserOutcomeEntryReject::VaultForbidden { tag }) => {
                        assert_eq!(out, format!("outer=0xf|tag={tag}|sub=0"));
                    }
                    Ok(()) => panic!("expected rejection for guard vector {inp}"),
                }
            }
            other => panic!("unexpected vector suite: {other}"),
        }
    }

    assert_eq!(total, 772, "expected exact 772 emulated vectors");
    assert_eq!(counts["error_display"], 418);
    assert_eq!(counts["standalone_route"], 96);
    assert_eq!(counts["standalone_edge"], 3);
    assert_eq!(counts["multisig_route"], 96);
    assert_eq!(counts["serializer_wire"], 96);
    assert_eq!(counts["rmp_conn_id"], 16);
    assert_eq!(counts["eip712_domain"], 24);
    assert_eq!(counts["vault_transfer_fold"], 8);
    assert_eq!(counts["withdraw3_fold"], 8);
    assert_eq!(counts["user_outcome_guard"], 7);
}
