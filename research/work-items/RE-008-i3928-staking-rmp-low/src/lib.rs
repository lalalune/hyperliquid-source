#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
pub struct Hex(pub [u8; 20]);
impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0; 42];
        serializer.serialize_str(staking_hex::encode(&mut buf, &self.0, false))
    }
}
#[derive(Serialize)]
pub struct RetiredSigner {
    pub validator: Hex,
    #[cfg(not(feature = "counterexample"))]
    pub last_epoch_round: Round,
    #[cfg(feature = "counterexample")]
    pub last_epoch_round: u64,
}
#[derive(Serialize)]
pub enum StakingLink {
    #[cfg_attr(feature = "counterexample", serde(rename = "requested"))]
    Requested {
        staking_user: Address,
    },
    TradingUser {
        staking_user: Address,
    },
    StakingUser {
        trading_user: Address,
    },
}
#[derive(Serialize)]
pub struct Address(pub Hex);
type Writer<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;
pub fn signer(v: &RetiredSigner, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
pub fn link(v: &StakingLink, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
#[derive(Serialize)]
pub struct Round(pub u64);

#[cfg(all(test, not(feature = "counterexample")))]
mod tests {
    use super::*;
    fn address() -> Address {
        Address(Hex([0xab; 20]))
    }
    fn check<T: Serialize>(
        v: &T,
        encode: fn(&T, &mut Writer) -> Result<(), rmp_serde::encode::Error>,
        pairs: &[(&str, Vec<u8>)],
        variant: Option<&str>,
    ) {
        let mut compact = Vec::new();
        encode(v, &mut Writer::new(&mut compact)).unwrap();
        let named = rmp_serde::to_vec_named(v).unwrap();
        for (is_named, bytes) in [(false, compact), (true, named)] {
            let mut expected = Vec::new();
            if let Some(name) = variant {
                expected.extend([0x81, 0xa0 + name.len() as u8]);
                expected.extend(name.as_bytes());
            }
            expected.push(if is_named { 0x80 } else { 0x90 } + pairs.len() as u8);
            for (key, value) in pairs {
                if is_named {
                    expected.push(0xa0 + key.len() as u8);
                    expected.extend(key.as_bytes());
                }
                expected.extend(value);
            }
            assert_eq!(bytes, expected);
        }
    }
    fn hex(pair: &str) -> Vec<u8> {
        let mut out = vec![0xd9, 42];
        out.extend(format!("0x{}", pair.repeat(20)).as_bytes());
        out
    }
    #[test]
    fn roles_and_keys() {
        for (v, tag, key) in [
            (
                StakingLink::Requested {
                    staking_user: address(),
                },
                "Requested",
                "staking_user",
            ),
            (
                StakingLink::TradingUser {
                    staking_user: address(),
                },
                "TradingUser",
                "staking_user",
            ),
            (
                StakingLink::StakingUser {
                    trading_user: address(),
                },
                "StakingUser",
                "trading_user",
            ),
        ] {
            check(&v, link, &[(key, hex("ab"))], Some(tag));
        }
    }
    #[test]
    fn round_widths_and_leading_zeroes() {
        for (round, bytes) in [
            (0, vec![0]),
            (127, vec![127]),
            (128, vec![0xcc, 128]),
            (u64::MAX, vec![0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ] {
            let v = RetiredSigner {
                validator: Hex([0; 20]),
                last_epoch_round: Round(round),
            };
            check(
                &v,
                signer,
                &[("validator", hex("00")), ("last_epoch_round", bytes)],
                None,
            );
        }
    }
}
#[inline(never)]
fn profile_signer(
    mut s: rmp_serde::encode::Compound<'_, &mut Vec<u8>, rmp_serde::config::DefaultConfig>,
    v: &Address,
) -> Result<(), rmp_serde::encode::Error> {
    serde::ser::SerializeStruct::serialize_field(
        &mut s,
        if cfg!(feature = "counterexample") {
            "Signer"
        } else {
            "signer"
        },
        v,
    )
}
#[derive(Serialize)]
pub enum NodeIp {
    Ip(std::net::Ipv4Addr),
}
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: String,
    pub description: String,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: Address,
}
pub fn profile(v: &CValidatorProfile, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    use serde::ser::SerializeStruct;
    let mut st = s.serialize_struct("CValidatorProfile", 6)?;
    st.serialize_field(
        if cfg!(feature = "counterexample") {
            "node_IP"
        } else {
            "node_ip"
        },
        &v.node_ip,
    )?;
    st.serialize_field("name", &v.name)?;
    st.serialize_field("description", &v.description)?;
    st.serialize_field("delegations_disabled", &Disabled(v.delegations_disabled))?;
    st.serialize_field("commission_bps", &v.commission_bps)?;
    profile_signer(st, &v.signer)?;
    Ok(())
}
struct Disabled(bool);
impl Serialize for Disabled {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_bool(s, self.0)
    }
}
#[inline(never)]
fn serialize_bool<S: Serializer>(s: S, value: bool) -> Result<S::Ok, S::Error> {
    s.serialize_bool(value)
}

#[cfg(all(test, not(feature = "counterexample")))]
#[test]
fn profile_wire_order() {
    for disabled in [false, true] {
        let v = CValidatorProfile {
            node_ip: NodeIp::Ip([192, 0, 2, 1].into()),
            name: "N".into(),
            description: String::new(),
            delegations_disabled: disabled,
            commission_bps: 256,
            signer: Address(Hex([0x0f; 20])),
        };
        let mut bytes = Vec::new();
        profile(&v, &mut Writer::new(&mut bytes)).unwrap();
        let mut expected = vec![
            0x96,
            0x81,
            0xa2,
            b'I',
            b'p',
            0x94,
            0xcc,
            192,
            0,
            2,
            1,
            0xa1,
            b'N',
            0xa0,
            if disabled { 0xc3 } else { 0xc2 },
            0xcd,
            1,
            0,
            0xd9,
            42,
        ];
        expected.extend(format!("0x{}", "0f".repeat(20)).as_bytes());
        assert_eq!(expected, bytes);
    }
}

#[derive(Serialize)]
pub struct Amount(pub u64);

#[derive(Serialize)]
pub struct EpochDelegation {
    #[cfg_attr(feature = "counterexample", serde(rename = "C"))]
    #[cfg_attr(not(feature = "counterexample"), serde(rename = "c"))]
    pub current: Amount,
    #[serde(rename = "m")]
    pub lazy_min: Amount,
    #[serde(rename = "e")]
    pub lazy_epoch_round: Round,
}

pub fn delegation(v: &EpochDelegation, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}

#[cfg(all(test, not(feature = "counterexample")))]
#[test]
fn epoch_delegation_keys_and_widths() {
    let v = EpochDelegation {
        current: Amount(128),
        lazy_min: Amount(0),
        lazy_epoch_round: Round(u64::MAX),
    };
    let mut compact = Vec::new();
    delegation(&v, &mut Writer::new(&mut compact)).unwrap();
    let mut positional = vec![0x93, 0xcc, 128, 0, 0xcf];
    let mut named = vec![0x83, 0xa1, b'c', 0xcc, 128, 0xa1, b'm', 0, 0xa1, b'e', 0xcf];
    positional.extend([0xff; 8]);
    named.extend([0xff; 8]);
    assert_eq!(compact, positional);
    assert_eq!(rmp_serde::to_vec_named(&v).unwrap(), named);
}
