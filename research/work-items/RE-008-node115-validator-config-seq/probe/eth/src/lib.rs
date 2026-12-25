// Probe for the consensus ValidatorConfig sequence decoder of #115 (MIT). Nothing is run.
use serde::Deserialize;
use std::hint::black_box;
use std::net::Ipv4Addr;

#[derive(Deserialize, Default)]
#[serde(try_from = "Vec<Ipv4Addr>")]
pub struct SentryIps(pub Vec<Ipv4Addr>);
impl TryFrom<Vec<Ipv4Addr>> for SentryIps {
    type Error = &'static str;
    fn try_from(v: Vec<Ipv4Addr>) -> Result<Self, Self::Error> {
        if v.len() > 2 { return Err("SentryIps can only have at most 2 IPs"); }
        Ok(Self(v))
    }
}

#[derive(Deserialize)]
pub struct ValidatorConfig {
    pub key: primitive_types::H256,
    #[serde(default)]
    pub sentry_ips: SentryIps,
}

#[inline(never)]
pub fn read(raw: &[u8]) -> bool {
    black_box(rmp_serde::from_slice::<ValidatorConfig>(black_box(raw))).is_ok()
}
