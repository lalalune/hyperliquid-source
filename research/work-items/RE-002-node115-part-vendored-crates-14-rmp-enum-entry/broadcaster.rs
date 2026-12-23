
/// DelayedAction.broadcaster as in RE-001-node115-evm-broadcaster/reader.rs (variant names Evm, Broadcaster from #115).
/// The 32-byte payload is Hash32 here instead of alt_evm_primitives::FixedBytes<32>: same size and alignment; the
/// payload readers are called from the separate visitor (0x3bd2c00), not from the deserialize_enum compared here.
pub mod broadcaster {
    use super::{Address, Hash32};
    #[derive(serde::Deserialize)] pub struct EvmTxHash(pub Hash32);
    #[derive(serde::Deserialize)] pub struct Broadcaster(pub Address);
    #[derive(serde::Deserialize)] pub enum DelayedActionBroadcaster { Evm(EvmTxHash), Broadcaster(Broadcaster) }
    #[inline(never)]
    pub fn decode(bytes: &[u8]) -> Result<DelayedActionBroadcaster, rmp_serde::decode::Error> {
        serde::Deserialize::deserialize(&mut rmp_serde::Deserializer::from_read_ref(bytes))
    }
}
