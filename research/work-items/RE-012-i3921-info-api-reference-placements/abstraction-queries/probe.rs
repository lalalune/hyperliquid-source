use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, 1));
    for kind in ["userAbstraction", "userDexAbstraction"] {
        for user in ["11".repeat(20), "11".repeat(19)] {
            let req = format!(r#"{{"type":"{kind}","user":"0x{user}"}}"#);
            let r = server.handle_post("127.0.0.1".parse().unwrap(), req.as_bytes(), 0.);
            println!("{kind} {} {}", r.status, r.body);
        }
    }
}
