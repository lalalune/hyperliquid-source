#[allow(dead_code)]
#[path = "../../../src/hl-node/src/info_request.rs"]
mod info_request;
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
fn nested(n: usize, shape: usize) -> String {
    let mut value = "1".to_owned();
    for i in 0..n {
        value = if shape == 0 || (shape == 2 && i % 2 == 0) {
            format!("[{value}]")
        } else {
            format!(r#"{{"x":{value}}}"#)
        };
    }
    value
}
fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0));
    let peer = "192.0.2.1".parse().unwrap();
    let mut cases = 0;
    let mut bad = 0;
    for n in [0, 1, 124, 125, 126, 127, 128, 129] {
        for shape in 0..3 {
            let val = nested(n, shape);
            for body in [
                format!(r#"{{"type":"meta","x":{val}}}"#),
                format!(r#"{{"x":{val},"type":"meta"}}"#),
                format!(r#"{{"type":"meta","x":{val},"y":{val}}}"#),
                format!(r#"{{"type":"meta","x":{val}}} trailing"#),
            ] {
                let oracle = info_request::read(Some("application/json"), body.as_bytes());
                let expected = oracle
                    .as_ref()
                    .map(|_| 200)
                    .unwrap_or_else(|e| e.status().0);
                assert_eq!(expected, if n <= 126 { 200 } else { 400 });
                let got = server.handle_post(peer, body.as_bytes(), 0.0);
                cases += 1;
                if got.status != expected || oracle.is_err_and(|e| got.body != e.text()) {
                    bad += 1;
                }
            }
        }
        println!("nested={n} cases={cases} cumulative_mismatches={bad}");
    }
    bad += check_numbers(&mut server, peer);
    assert_eq!(bad, 0);
}

fn check_numbers(server: &mut InfoApiServer, peer: std::net::IpAddr) -> usize {
    // Exercise both sides of every large power of ten used by the reader.
    let mut tokens = vec![
        "1e309".to_owned(),
        "-1.8e308".to_owned(),
        "1.7976931348623157e308".to_owned(),
        "1.7976931348623159e308".to_owned(),
        "1e-309".to_owned(),
        "1.79E+308".to_owned(),
        "0e999999999999999999999".to_owned(),
        "-1e-999999999999999999999".to_owned(),
        "1e2147483648".to_owned(),
        "1e-2147483648".to_owned(),
        "9".repeat(309),
        "9".repeat(308),
        format!("{}e-92", "9".repeat(400)),
        format!("{}e-91", "9".repeat(400)),
        format!("0.{}1e609", "0".repeat(300)),
        format!("0.{}1e610", "0".repeat(300)),
    ];
    for exp in 289..=308 {
        for prefix in [
            "17976931348623154",
            "17976931348623156",
            "17976931348623157",
            "17976931348623158",
            "17976931348623159",
            "18446744073709551615",
            "18446744073709551616",
        ] {
            let width = 309 - exp;
            let sig: String = prefix
                .chars()
                .chain(std::iter::repeat('0'))
                .take(width)
                .collect();
            tokens.push(format!("{sig}e{exp}"));
        }
    }
    let mut bad = 0;
    for t in &tokens {
        for body in [
            format!(r#"{{"type":"meta","x":{t}}}"#),
            format!(r#"{{"x":[{{"y":{t}}}],"type":"meta"}}"#),
            format!(r#"{{"type":"meta","x":"{t}"}}"#),
        ] {
            let oracle = info_request::read(Some("application/json"), body.as_bytes());
            let expected = oracle
                .as_ref()
                .map(|_| 200)
                .unwrap_or_else(|e| e.status().0);
            let got = server.handle_post(peer, body.as_bytes(), 0.0);
            if got.status != expected || oracle.is_err_and(|e| got.body != e.text()) {
                if bad < 4 {
                    println!("number {t}: expected {expected}, got {}", got.status);
                }
                bad += 1;
            }
        }
    }
    println!("numeric cases={} mismatches={bad}", tokens.len() * 3);
    bad
}
