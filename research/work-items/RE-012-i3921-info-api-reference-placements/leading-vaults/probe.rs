use info_api::{global_constants::ChainName, handler::*, response::vault_summaries::*};
fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, u64::MAX));
    let mut rows = Vec::new();
    for i in 0..24 {
        let mut leader = [0; 20];
        if i < 20 {
            leader[i] = 1;
        }
        rows.push(VaultSnapshot {
            name: match i {
                21 => "A\n\"雪\u{8}",
                22 => "",
                _ => "test",
            }
            .into(),
            vault_address: [255 - i as u8; 20],
            leader,
            is_closed: i == 20,
            relationship: VaultRelationship::Child,
            create_time_millis: 0,
            equity: -1,
        });
    }
    let req = br#"{"type":"leadingVaults","user":"0x0000000000000000000000000000000000000000"}"#;
    for n in 0..=24 {
        server.snapshot.vaults = Some(rows[..n].to_vec());
        let r = server.handle_post([127, 0, 0, 1].into(), req, 0.);
        println!("{n} {} {}", r.status, r.body);
    }
    for b in [
        br#"{"type":"leadingVaults"}"#.as_slice(),
        br#"{"type":"leadingVaults","user":"0x12"}"#,
    ] {
        println!(
            "invalid {}",
            server.handle_post([127, 0, 0, 1].into(), b, 0.).status
        );
    }
}
