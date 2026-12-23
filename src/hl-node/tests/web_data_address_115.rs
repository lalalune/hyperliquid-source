//! Native WebData user strings. See RE-012-i11361-web-data-address for the
//! map visitors and exact decoded bytes, including incomplete hex pairs.

use global_constants::ChainName;
use hl_node::info_request::{InfoRequest, Rejection, User, read};
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::router::{InfoHttpRouter, InfoRequestRateLimiter};

fn check(text: &str, expected: Option<[u8; 20]>) {
    for (name, weight) in [("webData2", 20), ("webData3", 60)] {
        let body = serde_json::to_vec(&serde_json::json!({"type": name, "user": text})).unwrap();
        let decoded = read(Some("application/json"), &body);
        let request = expected.map(|bytes| {
            if name == "webData2" {
                InfoRequest::WebData2 {
                    user: Some(User(bytes)),
                }
            } else {
                InfoRequest::WebData3 { user: User(bytes) }
            }
        });
        assert_eq!(decoded, request.ok_or(Rejection::Data), "{name} {text:?}");

        let server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0));
        let mut router = InfoHttpRouter::new(server, InfoRequestRateLimiter::new(60, 60_000));
        let peer = "192.0.2.10".parse().unwrap();
        let reply = router.route("POST", "/info", peer, &body, 1_000, 0.0);
        // Decoded requests reach the local snapshot's missing-state response.
        let (status, charge) = if expected.is_some() {
            (500, weight)
        } else {
            (422, 0)
        };
        assert_eq!(reply.status, status, "{name} {text:?}");
        assert_eq!(
            router.rate_limiter.used_weight(peer, 1_000),
            charge,
            "{name} {text:?}"
        );
    }
}

#[test]
fn web_data_prefix_and_width() {
    let digits = "aF".repeat(20);
    check(&format!("0x{digits}"), Some([0xaf; 20]));
    check(&digits, Some([0xaf; 20]));
    check(&format!("0X{digits}"), None);
    check(&digits[1..], None);
    check(&format!("0{digits}"), None);
    check(&format!("0x0{digits}"), None);
}

#[test]
fn web_data_width_counts_spaces_before_the_digit_scan() {
    let mut expected = [0; 20];
    expected[..2].copy_from_slice(&[0xab, 0xcd]);
    // Only two pairs are complete. The final E does not start a new byte.
    check(&format!("0xA\tB\nC\rD E{}", " ".repeat(31)), Some(expected));
    check(&" ".repeat(40), Some([0; 20]));
    check(&format!("{} ", "12".repeat(20)), None);
}

#[test]
fn web_data_rejects_bad_bytes_and_non_hex_digits() {
    for bad in ['\u{0000}', '\u{000b}', '\u{000c}', 'g', '_', 'é'] {
        let digits = "1".repeat(40 - bad.len_utf8());
        check(&format!("{digits}{bad}"), None);
    }
}

#[test]
fn only_web_data_2_accepts_a_null_user() {
    let read_json = |body: &[u8]| read(Some("application/json"), body);
    assert_eq!(
        read_json(br#"{"type":"webData2","user":null}"#),
        Ok(InfoRequest::WebData2 { user: None })
    );
    assert_eq!(
        read_json(br#"{"type":"webData3","user":null}"#),
        Err(Rejection::Data)
    );
}

#[test]
fn web_data_checks_every_ascii_byte_even_without_a_complete_pair() {
    // The #115 matrix in visitors.log substitutes each ASCII byte in
    // front of 39 spaces. Any accepted input leaves all 20 bytes zero.
    for byte in 0u8..=127 {
        let accepted = b"\t\n\r 0123456789ABCDEFabcdef".contains(&byte);
        let text = format!("{}{}", char::from(byte), " ".repeat(39));
        check(&text, accepted.then_some([0; 20]));
    }
}
