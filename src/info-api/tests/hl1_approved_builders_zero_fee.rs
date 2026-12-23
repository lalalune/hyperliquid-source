use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};

#[test]
fn approved_builders_omits_revoked_zero_fee_approvals() {
    let user = [1u8; 20];
    let revoked = [2u8; 20];
    let active = [3u8; 20];
    let other_user_builder = [4u8; 20];
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    // Revoking a builder approval re-approves it with a max fee of 0;
    // `maxBuilderFee` likewise answers 0 when there is no approval.
    snap.max_builder_fees.insert((user, revoked), 0);
    snap.max_builder_fees.insert((user, active), 10);
    snap.max_builder_fees.insert(([9u8; 20], other_user_builder), 10);

    let out = InfoApiServer::new(snap).handle_post(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        br#"{"type":"approvedBuilders","user":"0x0101010101010101010101010101010101010101"}"#,
        0.001,
    );
    assert_eq!(out.status, 200);
    assert_eq!(
        out.body,
        r#"["0x0303030303030303030303030303030303030303"]"#
    );
}
