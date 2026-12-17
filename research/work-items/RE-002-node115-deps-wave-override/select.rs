#![forbid(unsafe_code)]
use std::{collections::BTreeMap, net::SocketAddr};

pub type Overrides = BTreeMap<String, SocketAddr>;

/// The connector passes the selected address separately from the DNS candidates.
#[inline(never)]
pub fn select(input: &str, overrides: &Option<Overrides>) -> Option<SocketAddr> {
    let mut matched = None;
    let mut selected = None;
    if let Some(entries) = overrides {
        for (key, address) in entries {
            if input.contains(key.as_str()) {
                if matched.is_some() {
                    panic!("two matching urls {:?} {} {:?}", matched, key, *overrides);
                }
                matched = Some(key);
                selected = Some(*address);
            }
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    const V4: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80);
    const V6: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 443);

    #[test]
    fn disabled_empty_and_nonmatches() {
        assert_eq!(select("x", &None), None);
        assert_eq!(select("x", &Some(Overrides::new())), None);
        let entries = Some(Overrides::from([("Key".into(), V4)]));
        assert_eq!(select("key", &entries), None);
        assert_eq!(select("Ke", &entries), None);
        assert_eq!(select("Key", &entries), Some(V4));
    }

    #[test]
    fn empty_key_and_repeated_occurrences() {
        let any = Some(Overrides::from([(String::new(), V6)]));
        assert_eq!(select("", &any), Some(V6));
        assert_eq!(select("a", &any), Some(V6));
        let one = Some(Overrides::from([("é".into(), V4)]));
        assert_eq!(select("aééz", &one), Some(V4));
    }

    #[test]
    fn both_sides_of_search_cutoffs() {
        for n in [1, 2, 15, 16, 17, 31, 32, 33, 64] {
            let key = "x".repeat(n);
            let one = Some(Overrides::from([(key.clone(), V6)]));
            assert_eq!(select(&format!("a{key}b"), &one), Some(V6));
            assert_eq!(select(&format!("aa{}b", &key[1..]), &one), None);
        }
    }

    #[test]
    #[should_panic(expected = "two matching urls Some(\"a\") za Some(")]
    fn key_order_even_when_addresses_agree() {
        let entries = Some(Overrides::from([("za".into(), V4), ("a".into(), V4)]));
        select("za", &entries);
    }

    #[test]
    fn internal_nodes_and_ipv6() {
        let rows: Overrides = (0..100)
            .map(|i| (format!(":{i:03}:"), if i % 2 == 0 { V4 } else { V6 }))
            .collect();
        let entries = Some(rows);
        for (k, v) in entries.as_ref().unwrap() {
            assert_eq!(select(&format!("x{k}y"), &entries), Some(*v));
        }
    }
}
