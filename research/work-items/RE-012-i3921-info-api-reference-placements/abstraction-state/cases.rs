use global_constants::ChainName;
use info_api::handler::{AbstractionState, InfoApiServer, InfoStateSnapshot};
use std::io::Read;

fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, 1));
    let mut data = [0; 25000];
    let mut input = std::io::stdin().lock();
    while input.read_exact(&mut data).is_ok() {
        let key: [u8; 20] = data[128..148].try_into().unwrap();
        match AbstractionState::from_reader(&data[11000..], [key], |p| {
            data.get(if p == 0x64fd9b0 { 14500 } else { p as usize }..)
        }) {
            Err(e) => println!("{e:?}"),
            Ok(state) => {
                server.snapshot.abstraction = state;
                let user: String = key.iter().map(|x| format!("{x:02x}")).collect();
                let answers = ["userAbstraction", "userDexAbstraction"].map(|kind| {
                    let req = format!(r#"{{"user":"0x{user}","type":"{kind}"}}"#);
                    let r = server.handle_post("127.0.0.1".parse().unwrap(), req.as_bytes(), 0.);
                    assert_eq!(r.status, 200);
                    assert_eq!(server.active_snapshot_readers(), 0);
                    r.body
                });
                println!("{} {}", answers[0], answers[1]);
            }
        }
    }
}
