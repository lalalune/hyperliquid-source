use info_api::{global_constants::ChainName, handler::*};
fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, 0));
    let r = server.handle_post([127, 0, 0, 1].into(), br#"{"type":"vaultSummaries"}"#, 0.);
    println!("{} {}", r.status, r.body);
}
