// SPDX-License-Identifier: MIT
//! Run only the source-built Info API on synthetic input supplied via stdin.
use info_api::global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use std::io::{self, Read};
use std::net::Ipv4Addr;

fn main() {
    let mut image = Vec::new();
    io::stdin().read_to_end(&mut image).unwrap();
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, 41, 0);
    if state.apply_exchange_status(&image).is_none() {
        println!("unavailable");
        return;
    }
    let response = InfoApiServer::new(state).handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"exchangeStatus"}"#,
        0.0,
    );
    assert_eq!(response.status, 200);
    println!("{}", response.body);
}
