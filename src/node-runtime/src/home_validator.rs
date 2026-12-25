//! Checks of the `run-validator` wallet against the state, `0x24b7920`
//! (`node/src/consensus/config.rs:29..61`, RE-012-i3927-validator-home-checks).

use std::{collections::BTreeMap, net::Ipv4Addr};

use dex_registry::format_address_hex;
use node115_base::l1_map::L1Map;

use crate::home_node::HomeNodeState;

type Address = [u8; 20];

/// Returns the IP that the state has for the validator of `wallet`. If the
/// wallet signs for several, the last one in key order counts.
///
/// `public_ip` is the text of the public address lookup (`0x1562670`). Text
/// that is no IPv4 address only gives a warning. `node_ips` is the map of
/// `0x5b2aa70`, signers with stake to their IPs. A signer of one of the four
/// main validators of the chain needs neither the same IP nor an entry there.
///
/// # Panics
/// With the text of #115, for a wallet that may not run. On `Local`, which has
/// no main validators, for every wallet that signs for a validator.
pub fn check(
    home: &HomeNodeState,
    ip_by_key: &BTreeMap<Address, Ipv4Addr>,
    wallet: Address,
    public_ip: &str,
    node_ips: &L1Map<Address, Ipv4Addr>,
    warn: impl FnOnce(String),
) -> Ipv4Addr {
    let own = home.signers.iter().filter(|&(_, signer)| *signer == wallet);
    let Some(&state_ip) = own.filter_map(|(key, _)| ip_by_key.get(key)).last() else {
        panic!(
            "CONFIGURATION ERROR: running with wallet that is not a validator, address={}",
            format_address_hex(&wallet)
        );
    };
    let main = home.main_signers().contains(&wallet);
    match public_ip.parse::<Ipv4Addr>() {
        Err(error) => warn(format!(
            "could not get public ip, not validating against abci state: {error} @@ [public_ip: {public_ip:?}] @ [abci_node_ip: {state_ip:?}]"
        )),
        Ok(ip) => assert!(
            main || ip == state_ip,
            "CONFIGURATION ERROR: public_ip does not match abci state. public_ip={public_ip} abci_node_ip={state_ip}"
        ),
    }
    assert!(
        main || node_ips.get(&wallet).is_some(),
        "CONFIGURATION ERROR: validator is not in node_ips: {}",
        format_address_hex(&wallet)
    );
    state_ip
}
