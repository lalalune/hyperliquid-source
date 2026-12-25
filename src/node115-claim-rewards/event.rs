use super::alloc::{string::String, vec, vec::Vec};
use super::{Fault, LabelContext, Metadata, event_label, event_quantity};

/// Claim variant only. The unused payload and tail are opaque in the target.
/// Zero filling them here does not imply deterministic native padding.
#[derive(Debug)]
#[repr(C)]
pub struct ClaimEvent {
    pub recipients: Vec<[u8; 20]>,
    tag: u64,
    pub label: String,
    pub quantity: f64,
    unused: [u8; 136],
    pub context: [u8; 32],
    pub state_bytes: [u8; 12],
}

impl ClaimEvent {
    pub fn tag(&self) -> u64 {
        self.tag
    }
}

/// Selected fields relative to the handler's second argument.
pub struct EventState {
    pub tag: u32,
    pub word_08: u64,
    pub word_28: u64,
    pub bytes_60: [u8; 12],
    pub mode_170a: u8,
}

impl EventState {
    /// Build one event after account credit. Both token projections must
    /// describe the same rows. The context callback models 0x421dc00.
    pub fn record<B, E>(
        &self,
        user: [u8; 20],
        pair: (u64, u64),
        metadata: &[Metadata],
        labels: &LabelContext<B>,
        context_id: impl FnOnce(u8, u64, u64, u64) -> [u8; 32],
        lookup: impl FnOnce(&B, u64) -> Result<Option<(u64, bool)>, E>,
    ) -> Result<ClaimEvent, Fault> {
        let recipients = vec![user];
        let context = if self.tag == 1 {
            context_id(self.mode_170a, self.word_28, self.word_08, 0)
        } else {
            [0; 32]
        };
        let quantity = event_quantity(pair, metadata)?;
        Ok(ClaimEvent {
            recipients,
            tag: (1 << 63) + 17,
            label: event_label(pair.0, labels, lookup),
            quantity,
            unused: [0; 136],
            context,
            state_bytes: self.bytes_60,
        })
    }
}
