use serde::{Serialize, Serializer};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Validator([u8; 20]);

#[inline(never)]
fn address<S: Serializer>(
    scratch: &mut [u8],
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    node115_alt_trading_action_serialize::hex::serialize_raw(scratch, bytes, serializer)
}
impl Serialize for Validator {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        address(&mut [0; 42], &self.0, serializer)
    }
}

#[derive(Serialize)]
pub struct RetiredSigner {
    validator: Validator,
    last_epoch_round: Round,
}

type Pretty<'a, 'b> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;

#[no_mangle]
pub fn write_retired(row: &RetiredSigner, s: &mut Pretty<'_, '_>) -> serde_json::Result<()> {
    row.serialize(s)
}
#[no_mangle]
pub fn write_round(row: &u64, s: &mut Pretty<'_, '_>) -> serde_json::Result<()> {
    row.serialize(s)
}
#[derive(Serialize)]
pub struct Round(u64);
