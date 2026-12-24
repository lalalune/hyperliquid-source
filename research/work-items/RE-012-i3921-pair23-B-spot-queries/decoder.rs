// Public handler only. No node, sockets or external state.
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use std::net::{IpAddr, Ipv4Addr};

fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, 1));
    for (name, fields) in [
        ("missing", ""),
        ("false", r#","ignorePortfolioMargin":false"#),
        ("true", r#","ignorePortfolioMargin":true"#),
        ("null", r#","ignorePortfolioMargin":null"#),
        ("number", r#","ignorePortfolioMargin":1"#),
        ("string", r#","ignorePortfolioMargin":"false""#),
        ("object", r#","ignorePortfolioMargin":{}"#),
        ("array", r#","ignorePortfolioMargin":[]"#),
        (
            "duplicate",
            r#","ignorePortfolioMargin":false,"ignorePortfolioMargin":true"#,
        ),
    ] {
        let request = format!(
            r#"{{"type":"spotClearinghouseState","user":"0x{}"{fields}}}"#,
            "42".repeat(20)
        );
        let response =
            server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), request.as_bytes(), 0.001);
        println!("{name}\t{}\t{}", response.status, response.body);
    }
}
