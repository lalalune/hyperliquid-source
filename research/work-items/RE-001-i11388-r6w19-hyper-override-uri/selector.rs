// MIT. Independently expressed model of the observed selection loop.
// No claim that this is the original source or a whole-constructor rebuild.
use std::{collections::BTreeMap, net::SocketAddr};
#[no_mangle]
#[inline(never)]
pub fn select_override(input: &String, overrides: &Option<BTreeMap<String, SocketAddr>>) -> Option<SocketAddr> {
    let mut previous: Option<&String> = None;
    let mut address = None;
    if let Some(entries) = overrides {
        for (pattern, candidate) in entries {
            if input.contains(pattern.as_str()) {
                if previous.is_some() {
                    panic!("two matching urls {:?} {} {:?}", previous, pattern, *overrides);
                }
                previous = Some(pattern);
                address = Some(*candidate);
            }
        }
    }
    address
}
