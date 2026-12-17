#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Hex([u8; 20]);
#[derive(Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Address(Hex);
impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = [b'0'; 42];
        out[1] = b'x';
        for (pair, &b) in out[2..].chunks_exact_mut(2).zip(&self.0) {
            pair[0] = b"0123456789abcdef"[usize::from(b >> 4)];
            pair[1] = b"0123456789abcdef"[usize::from(b & 15)];
        }
        s.serialize_str(std::str::from_utf8(&out).unwrap())
    }
}

use base_l1map::L1Map;
use std::collections::BTreeSet;

struct Balances<K, V>(L1Map<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Balances<K, V> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}
struct Rows<K, V>(L1Map<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Rows<K, V> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}
#[derive(Serialize)]
enum NodeIp {
    Ip(std::net::Ipv4Addr),
}
#[derive(Serialize)]
struct Profile {
    node_ip: NodeIp,
    name: String,
    description: String,
    delegations_disabled: bool,
    commission_bps: u64,
    signer: Address,
}
#[derive(Serialize)]
struct Genesis {
    user_balances: Balances<Address, u64>,
    existing_token_balances: Balances<u64, u64>,
    blacklist_users: BTreeSet<Address>,
}
#[derive(Serialize)]
struct Fields {
    validator_to_profile: Rows<Address, Profile>,
    code_to_referrer: Rows<String, Address>,
    token_to_genesises: Rows<u64, Genesis>,
    token_to_max_supply: Rows<u64, u64>,
}
fn main() {
    black_box(rmp_serde::to_vec_named::<Rows<Address, Profile>> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Rows<String, Address>> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Rows<u64, Genesis>> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<Rows<u64, u64>> as fn(&_) -> _);
    black_box(NodeIp::Ip(std::net::Ipv4Addr::LOCALHOST));
    black_box(rmp_serde::to_vec_named::<Fields> as fn(&Fields) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn ring_wrap_and_tree_order() {
        let mut ring = VecDeque::with_capacity(2);
        ring.push_back((1, 1));
        ring.push_back((0, 127));
        ring.pop_front();
        ring.push_back((128, u64::MAX));
        assert!(!ring.as_slices().1.is_empty());
        let tree = [(128, u64::MAX), (0, 127)].into();
        for rows in [Rows(L1Map::Small(ring)), Rows(L1Map::Large(tree))] {
            let mut expected = vec![0x92, 0x92, 0, 127, 0x92, 0xcc, 128, 0xcf];
            expected.extend([0xff; 8]);
            assert_eq!(
                rmp_serde::to_vec_named::<Rows<u64, u64>>(&rows).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn genesis_in_both_modes() {
        let value = Genesis {
            user_balances: Balances(L1Map::Large(Default::default())),
            existing_token_balances: Balances(L1Map::Small([(2, 3)].into())),
            blacklist_users: BTreeSet::new(),
        };
        assert_eq!(rmp_serde::to_vec_named(&value).unwrap(),
            b"\x83\xaduser_balances\x90\xb7existing_token_balances\x91\x92\x02\x03\xafblacklist_users\x90");
        assert_eq!(
            rmp_serde::to_vec(&value).unwrap(),
            [0x93, 0x90, 0x91, 0x92, 2, 3, 0x90]
        );
    }

    #[test]
    fn named_profile_and_referral() {
        let addr = || Address(Hex([0xab; 20]));
        let p = Profile {
            node_ip: NodeIp::Ip(std::net::Ipv4Addr::LOCALHOST),
            name: "n".into(),
            description: String::new(),
            delegations_disabled: true,
            commission_bps: 256,
            signer: addr(),
        };
        let mut expected = b"\x86\xa7node_ip\x81\xa2Ip\x94\x7f\0\0\x01\xa4name\xa1n\xabdescription\xa0\xb4delegations_disabled\xc3\xaecommission_bps\xcd\x01\0\xa6signer".to_vec();
        let text = b"\xd9\x2a0xabababababababababababababababababababab";
        expected.extend(text);
        assert_eq!(rmp_serde::to_vec_named(&p).unwrap(), expected);
        let rows: Rows<String, Address> = Rows(L1Map::Small([("x".into(), addr())].into()));
        let mut expected = b"\x91\x92\xa1x".to_vec();
        expected.extend(text);
        assert_eq!(rmp_serde::to_vec_named(&rows).unwrap(), expected);
    }
}
