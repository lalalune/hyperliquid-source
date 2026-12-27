//! The sentry addresses of a validator. The error text is in the node.
use serde::Deserialize;
use std::net::Ipv4Addr;

#[derive(Deserialize, Default)]
#[serde(try_from = "Vec<Ipv4Addr>")]
pub struct SentryIps(pub Vec<Ipv4Addr>);

impl TryFrom<Vec<Ipv4Addr>> for SentryIps {
    type Error = &'static str;
    fn try_from(v: Vec<Ipv4Addr>) -> Result<Self, Self::Error> {
        if v.len() > 2 {
            return Err("SentryIps can only have at most 2 IPs");
        }
        Ok(Self(v))
    }
}
