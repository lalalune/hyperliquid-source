//! Offline differential & loopback HTTP/TLS integration tests for node #115
//! signed-request JSON writer `0x2d3dd50` (`RE-012-i11360-signed-request-json-w1`).
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;

use hl_node::action_wire::eip712::ChainSelector;
use hl_node::action_wire::{ActionContext, keccak256};
use hl_node::http_client::{HttpClient, HttpClientConfig};
use hl_node::node115_consensus::verification_primitives;
use hl_node::send_signed::{
    Signature, SignedRequest, build_request, format_address_hex, format_u256_hex,
    post_local_exchange, unit_body,
};
use hl_node::tls_client::HttpsConnectorConfig;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{NameType, SslAcceptor, SslMethod};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509Name};

const VECTORS_TSV: &str = include_str!(
    "../../../research/work-items/RE-012-i11360-signed-request-json-w1/vectors.tsv"
);

fn parse_hex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N, "hex len mismatch: {hex}");
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn parse_u256_hex_quantity(text: &str) -> [u8; 32] {
    let raw = text.strip_prefix("0x").expect("0x prefix");
    assert!(!raw.is_empty() && raw.len() <= 64);
    let padded = format!("{raw:0>64}");
    parse_hex(&padded)
}

#[test]
fn signed_request_json_matches_interpreted_node115_0x2d3dd50() {
    let mut rows = 0usize;
    for line in VECTORS_TSV.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 10, "unexpected columns in {line}");
        let name = cols[0];
        let action_index: usize = cols[1].parse().unwrap();
        let r: [u8; 32] = parse_hex(cols[2]);
        let s: [u8; 32] = parse_hex(cols[3]);
        let v: u8 = cols[4].parse().unwrap();
        let nonce: u64 = cols[5].parse().unwrap();
        let vault_address = if cols[6] == "-" {
            None
        } else {
            Some(parse_hex::<20>(cols[6]))
        };
        let is_frontend = cols[7] == "1";
        let expires_after = if cols[8] == "-" {
            None
        } else {
            Some(cols[8].parse::<u64>().unwrap())
        };
        let expected_json = cols[9];

        let req = SignedRequest {
            index: action_index,
            nonce,
            vault_address,
            expires_after,
            signature: Signature { r, s, v },
        };
        let actual = req
            .to_unit_json(is_frontend)
            .unwrap_or_else(|| panic!("unit json missing for {name}"));
        assert_eq!(actual, expected_json, "JSON mismatch on vector {name}");
        rows += 1;
    }
    assert_eq!(rows, 10);
}

#[test]
fn hex_formatters_match_node115_boundaries() {
    assert_eq!(format_u256_hex(&[0u8; 32]), "0x0");
    let mut one = [0u8; 32];
    one[31] = 0x0a;
    assert_eq!(format_u256_hex(&one), "0xa");
    let mut leading_nibble = [0u8; 32];
    leading_nibble[0] = 0x01;
    assert_eq!(
        format_u256_hex(&leading_nibble),
        format!("0x1{}", "0".repeat(62))
    );
    assert_eq!(
        format_address_hex(&[0u8; 20]),
        "0x0000000000000000000000000000000000000000"
    );
}

fn read_http_request(stream: &mut impl Read) -> (String, String) {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        raw.push(byte[0]);
    }
    let head = String::from_utf8(raw).unwrap();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .expect("content-length")
        .parse()
        .unwrap();
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).unwrap();
    (head, String::from_utf8(body).unwrap())
}

#[test]
fn post_local_exchange_sends_node115_json_and_recovers_signer_over_loopback_http() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let req = read_http_request(&mut sock);
        sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 15\r\n\r\n{\"status\":\"ok\"}")
            .unwrap();
        req
    });

    let secret = keccak256(b"i11360-local-exchange-http-test");
    let signer = hl_node::wallet::secret_key_to_address(&secret).unwrap();
    let signed = build_request(&secret, ChainSelector::Local, 0, 1_700_000_000_123, 1_700_000_000_100)
        .unwrap();
    let action_json = r#"{"type":"noop"}"#;
    let url = format!("http://localhost:{}/exchange", addr.port());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let reply = rt
        .block_on(async {
            let client = HttpClient::new(HttpClientConfig::default()).unwrap();
            post_local_exchange(&client, &url, &signed, action_json, false).await
        })
        .unwrap();
    assert_eq!(reply, r#"{"status":"ok"}"#);

    let (head, body) = server.join().unwrap();
    assert_eq!(
        head,
        format!(
            "POST /exchange HTTP/1.1\r\ncontent-type: application/json\r\nhost: localhost:{}\r\ncontent-length: {}\r\n\r\n",
            addr.port(),
            body.len()
        )
    );
    assert_eq!(body, signed.to_unit_json(false).unwrap());

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["action"]["type"], "noop");
    assert_eq!(parsed["nonce"], 1_700_000_000_123u64);
    assert_eq!(parsed["expiresAfter"], 1_700_000_030_100u64);
    assert!(parsed.get("vaultAddress").is_none());
    assert!(parsed.get("isFrontend").is_none());

    let r = parse_u256_hex_quantity(parsed["signature"]["r"].as_str().unwrap());
    let s = parse_u256_hex_quantity(parsed["signature"]["s"].as_str().unwrap());
    let v = parsed["signature"]["v"].as_u64().unwrap() as u8;
    let rec = Signature { r, s, v }.node_record();
    let ctx = ActionContext {
        chain: ChainSelector::Local,
        nonce: signed.nonce,
        vault_address: None,
        expires_after: signed.expires_after,
    };
    let curve = &verification_primitives().curve;
    assert_eq!(
        ctx.recover_l1_signer(curve, &unit_body(0).unwrap(), &rec),
        Ok(signer)
    );
}

fn self_signed_ca_and_leaf(host: &str) -> (X509, PKey<Private>, Vec<u8>) {
    let make = |issuer: Option<(&X509, &PKey<Private>)>, cn: &str| {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut subj = X509Name::builder().unwrap();
        subj.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let subj = subj.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&subj).unwrap();
        cert.set_issuer_name(issuer.map_or(&subj, |(c, _)| c.subject_name()))
            .unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        if issuer.is_none() {
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
        } else {
            let san = SubjectAlternativeName::new()
                .dns(cn)
                .build(&cert.x509v3_context(None, None))
                .unwrap();
            cert.append_extension(san).unwrap();
        }
        cert.sign(issuer.map_or(&key, |(_, k)| k), MessageDigest::sha256())
            .unwrap();
        (cert.build(), key)
    };
    let (ca, ca_key) = make(None, "i11360 loopback test ca");
    let (leaf, leaf_key) = make(Some((&ca, &ca_key)), host);
    (leaf, leaf_key, ca.to_pem().unwrap())
}

#[test]
fn post_local_exchange_works_over_tls_with_hyper_fork_address_override() {
    let host = "api.hyperliquid.xyz";
    let (cert, key, root_pem) = self_signed_ca_and_leaf(host);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        builder.set_private_key(&key).unwrap();
        builder.set_certificate(&cert).unwrap();
        let acceptor = builder.build();
        let (tcp, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(tcp).unwrap();
        let sni = tls.ssl().servername(NameType::HOST_NAME).map(str::to_owned);
        let req = read_http_request(&mut tls);
        tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 15\r\n\r\n{\"status\":\"ok\"}")
            .unwrap();
        (sni, req)
    });

    let mut config = HttpClientConfig::default();
    config.tls = HttpsConnectorConfig {
        extra_root_certs_pem: vec![root_pem],
        ..HttpsConnectorConfig::default()
    };
    config.resolver = Arc::new(|_, port| Ok(vec![SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), port))]));
    config
        .http
        .set_url_to_socket_addr(Some(BTreeMap::from([(host.to_owned(), addr)])));

    let secret = keccak256(b"i11360-tls-override-test");
    let signed = build_request(&secret, ChainSelector::Mainnet, 5, 1_700_000_000_555, 1_700_000_000_500)
        .unwrap();
    let action_json = r#"{"type":"claimRewards"}"#;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let reply = rt
        .block_on(async {
            let client = HttpClient::new(config).unwrap();
            post_local_exchange(
                &client,
                &format!("https://{host}/exchange"),
                &signed,
                action_json,
                false,
            )
            .await
        })
        .unwrap();
    assert_eq!(reply, r#"{"status":"ok"}"#);

    let (sni, (head, body)) = server.join().unwrap();
    assert_eq!(sni.as_deref(), Some(host));
    assert_eq!(
        head,
        format!(
            "POST /exchange HTTP/1.1\r\ncontent-type: application/json\r\nhost: {host}\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
    );
    assert_eq!(body, signed.to_unit_json(false).unwrap());
}
