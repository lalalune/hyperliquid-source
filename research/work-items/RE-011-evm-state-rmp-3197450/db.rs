pub mod evm_db {
use serde::Deserialize as De;
#[derive(De)]
pub enum EvmDbSerde { NoEvmDb {} }
/// Handle to the account database. The checkpoint stores only a marker.
pub struct EvmDb;
impl Drop for EvmDb { fn drop(&mut self) {} }
impl<'de> De<'de> for EvmDb {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let marker = EvmDbSerde::deserialize(d)?;
        Ok(marker.into())
    }
}
impl From<EvmDbSerde> for EvmDb { fn from(_: EvmDbSerde) -> Self { EvmDb } }
}
pub use evm_db::*;
