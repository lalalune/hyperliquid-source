use info_api::{global_constants::ChainName, handler::*};
fn main() {
    let mut server = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 55, u64::MAX));
    let req = br#"{"type":"extraAgents","user":"0x0000000000000000000000000000000000000000"}"#;
    let miss = br#"{"type":"extraAgents","user":"0x0000000000000000000000000000000000000001"}"#;
    let query = |srv: &mut InfoApiServer, body: &[u8]| {
        let r = srv.handle_post([127, 0, 0, 1].into(), body, 0.);
        if r.status == 422 {
            println!("422");
        } else {
            println!("{} {}", r.status, r.body);
        }
    };
    #[cfg(current)]
    server.snapshot.extra_agents.insert([0; 20], vec![]);
    query(&mut server, req);
    #[cfg(current)]
    {
        let mut rows = Vec::new();
        for (j, line) in include_str!("dates.tsv").lines().enumerate() {
            let f: Vec<u32> = line
                .split_whitespace()
                .map(|n| n.parse().unwrap())
                .collect();
            let mut address = [0; 20];
            address[0] = 255 - j as u8;
            address[19] = j as u8;
            rows.push(ExtraAgentSnapshot {
                name: ["", "Å\"\n", "a", "z"][j % 4].into(),
                address,
                packed_date: f[0] as i32,
                seconds: f[1],
                nanoseconds: f[2],
            });
        }
        server.snapshot.extra_agents.insert([0; 20], rows);
    }
    query(&mut server, miss);
    query(&mut server, req);
    query(&mut server, br#"{"type":"extraAgents"}"#);
}
