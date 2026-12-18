// MIT. Static serializer probes for node 115 issue 3925.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultEquityEntry {
    vault_address: Address,
    equity: Decimal,
    locked_until_timestamp: u64,
}
struct Decimal(f64);
impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
#[repr(C)]
enum Relationship {
    Normal,
    Child,
    Parent { #[serde(rename="childAddresses")] child_addresses: Vec<Address> },
}
#[repr(C)]
struct VaultSummaryApi {
    relationship: Relationship,
    name: String,
    tvl: Decimal,
    create_time_millis: u64,
    vault_address: Address,
    leader: Address,
    is_closed: bool,
}
impl Serialize for VaultSummaryApi {
    fn serialize<S: Serializer>(&self,s: S) -> Result<S::Ok,S::Error> {
        let mut obj = s.serialize_struct("VaultSummaryApi",7)?;
        obj.serialize_field("name",&self.name)?;
        obj.serialize_field("vaultAddress",&self.vault_address)?;
        obj.serialize_field("leader",&self.leader)?;
        obj.serialize_field("tvl",&self.tvl)?;
        obj.serialize_field("isClosed",&self.is_closed)?;
        obj.serialize_field("relationship",&self.relationship)?;
        obj.serialize_field("createTimeMillis",&self.create_time_millis)?;
        obj.end()
    }
}
const _: () = assert!(std::mem::size_of::<VaultSummaryApi>() == 120);
fn api<T: Serialize>() {
    pin::<T, &mut serde_json::Serializer<Vec<u8>>>();
    pin::<T, &mut serde_json::Serializer<&mut Vec<u8>>>();
}

use std::collections::BTreeSet;
#[derive(Serialize)]
struct AddressName {
    address: Address,
    name: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PerpDexState {
    total_vault_equity: Decimal,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    perps_at_open_interest_cap: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    leading_vaults: Vec<AddressName>,
}

// Only the outer record and field offsets are under test. State contents unknown.
#[repr(C)]
struct SubAccountApi {
    spot: [u64; 21],
    name: String,
    clearinghouse: [u64; 14],
    user: Address,
    master: Address,
}
#[inline(never)]
fn spot_field<S: SerializeStruct>(s: &mut S, row: &[u64; 21]) -> Result<(), S::Error> {
    s.serialize_field("spotState", row)
}
impl Serialize for SubAccountApi {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut obj = s.serialize_struct("SubAccountApi", 5)?;
        obj.serialize_field("name", &self.name)?;
        obj.serialize_field("subAccountUser", &self.user)?;
        obj.serialize_field("master", &self.master)?;
        obj.serialize_field("clearinghouseState", &self.clearinghouse)?;
        spot_field(&mut obj, &self.spot)?;
        obj.end()
    }
}
