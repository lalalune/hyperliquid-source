// Synthetic public-API comparison only. The captured executable is never loaded.
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::spot::SpotStateReply;
use std::net::{IpAddr, Ipv4Addr};

fn main() {
    for enabled in [false, true] {
        for enriched in [false, true] {
            let mut snapshot = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            let reply = SpotStateReply {
                portfolio_margin_enabled: enabled,
                portfolio_margin_ratio: enriched.then(|| "0.25".into()),
                token_to_portfolio_borrow_ratio: enriched.then(Default::default),
                token_to_portfolio_supply_ratio: enriched.then(Default::default),
                token_to_available_after_maintenance: enriched.then(Default::default),
                ..SpotStateReply::default()
            };
            snapshot.spot_states.insert([0x42; 20], reply);
            let mut server = InfoApiServer::new(snapshot);
            for ignore in [false, true] {
                let request = format!(
                    r#"{{"type":"spotClearinghouseState","user":"0x{}","ignorePortfolioMargin":{ignore}}}"#,
                    "42".repeat(20)
                );
                let response =
                    server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), request.as_bytes(), 0.001);
                assert_eq!(response.status, 200);
                println!("{enabled}\t{enriched}\t{ignore}\t{}", response.body);
            }
        }
    }
}
