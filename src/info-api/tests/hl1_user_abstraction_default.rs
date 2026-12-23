use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, UserAbstraction};

fn reply(snap: InfoStateSnapshot, kind: &str) -> String {
    let out = InfoApiServer::new(snap).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        format!(
            r#"{{"type":"{kind}","user":"0x0101010101010101010101010101010101010101"}}"#
        )
        .as_bytes(),
        0.001,
    );
    assert_eq!(out.status, 200);
    out.body
}

#[test]
fn default_abstraction_is_not_disabled_by_the_global_other_flag() {
    let user = [1u8; 20];
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    // The global flag disables active non-portfolio abstractions; a user
    // who never enabled one is still Default, not Disabled.
    snap.abstraction.disable_other = true;
    snap.abstraction.users.insert(user, UserAbstraction::Default);
    assert_eq!(reply(snap.clone(), "userAbstraction"), r#""default""#);
    assert_eq!(reply(snap.clone(), "userDexAbstraction"), "null");

    // An active dex abstraction is still reported disabled under the flag.
    snap.abstraction.users.insert(user, UserAbstraction::Dex);
    assert_eq!(reply(snap.clone(), "userAbstraction"), r#""disabled""#);
    assert_eq!(reply(snap, "userDexAbstraction"), "false");
}
