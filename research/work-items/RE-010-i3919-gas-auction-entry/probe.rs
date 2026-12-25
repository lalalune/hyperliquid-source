use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
struct Amount(u64);
impl Serialize for Amount {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.to_string().serialize(s)
    }
}
#[derive(Serialize)]
struct GasAuctionDetails {
    token: String,
    amount: Amount,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum LedgerDelta {
    DeployGasAuction(GasAuctionDetails),
    Deposit(GasAuctionDetails),
}
fn main() {
    type Compact<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
    type Map<'a> = <Compact<'a> as Serializer>::SerializeMap;
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, String> as *const ());
    black_box(<Map<'static> as SerializeMap>::serialize_entry::<str, Amount> as *const ());
    black_box(<LedgerDelta as Serialize>::serialize::<Compact<'static>> as *const ());
}
