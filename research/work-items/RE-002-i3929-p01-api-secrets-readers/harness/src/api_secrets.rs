//! Clean-room ApiSecrets (base/src/api_secrets.rs) for node 115, MIT. Field names from node 115 FIELDS rodata; types inferred from the readers.
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use serde::Deserialize;
use global_constants::{AwsName, Chain};

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
pub struct ApiSecrets {
    pub slack_key: Option<String>,
    pub mainnet_slack_channel: Option<String>,
    pub testnet_slack_channel: Option<String>,
    pub sandbox_slack_channel: Option<String>,
    pub pager_duty_key: Option<String>,
    pub eth_chain_to_rpc_provider_to_keys: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    pub chain_to_etherscan_ws_urls: BTreeMap<String, (String, Option<String>)>,
    pub etherscan_keys: Vec<String>,
    pub etherscan_v2_keys: Vec<String>,
    pub zip_and_upload_skip_cp: Vec<String>,
    pub internal_ips: BTreeMap<String, Ipv4Addr>,
    pub s3_bucket: Option<String>,
    pub chain_to_replica_s3_bucket: Option<BTreeMap<Chain, String>>,
    pub s3_daily_prefix: Option<String>,
    pub visor_remote: Option<String>,
    pub b_keys: Option<BTreeMap<AwsName, String>>,
    pub cg_key: Option<String>,
    #[serde(flatten)]
    pub other: BTreeMap<String, serde_json::Value>,
}

#[inline(never)]
pub fn from_json_str(s: &str) -> serde_json::Result<ApiSecrets> {
    serde_json::from_str(s)
}

#[inline(never)]
pub fn from_msgpack(s: &[u8]) -> Result<ApiSecrets, rmp_serde::decode::Error> {
    rmp_serde::from_slice(s)
}


/// Build device: more users of the drop of io::Error (RE-008 alt-state-type-decoders io-drop-value).
pub trait DropsIoError {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
impl DropsIoError for Reader {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) { std::hint::black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) { std::hint::black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
}
#[inline(never)]
pub fn io_company() {
    std::hint::black_box([<Reader as DropsIoError>::one::<u8> as *const (), <Reader as DropsIoError>::two::<u8> as *const ()]);
}

/// Build device: second users of the tree iterators' drop (RE-008 vote-rows), so BTreeMap::drop inlines.
#[inline(never)]
pub fn rows_chain(m: BTreeMap<Chain, String>) -> Vec<(Chain, String)> { m.into_iter().collect() }
#[inline(never)]
pub fn rows_aws(m: BTreeMap<AwsName, String>) -> Vec<(AwsName, String)> { m.into_iter().collect() }
#[inline(never)]
pub fn rows_ips(m: BTreeMap<String, Ipv4Addr>) -> Vec<(String, Ipv4Addr)> { m.into_iter().collect() }
