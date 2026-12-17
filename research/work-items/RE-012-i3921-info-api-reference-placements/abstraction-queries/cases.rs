use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, UserAbstraction::*};

fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, 1));
    for flags in 0..4 {
        for (tag, mode) in [Default, Disabled, Dex, Unified, Portfolio].into_iter().enumerate() {
            let state = &mut server.snapshot.abstraction;
            state.disable_portfolio = flags & 1 != 0;
            state.disable_other = flags & 2 != 0;
            state.users.insert([0xab; 20], mode);
            for diff in 0..=20 {
                let mut key = [0xab; 20];
                if diff < 20 {
                    key[diff] ^= 1;
                }
                let user: String = key.iter().map(|x| format!("{x:02X}")).collect();
                for kind in ["userAbstraction", "userDexAbstraction"] {
                    let req = format!(r#"{{"type":"{kind}","user":"0x{user}"}}"#);
                    let r = server.handle_post("127.0.0.1".parse().unwrap(), req.as_bytes(), 0.);
                    assert_eq!(r.status, 200);
                    assert_eq!(server.active_snapshot_readers(), 0);
                    println!("{flags} {tag} {diff} {kind} {}", r.body);
                }
            }
        }
    }
}
