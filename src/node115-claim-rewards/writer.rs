use super::{ClaimEvent, alloc::vec::Vec};

/// Projected rolling writer at recorder +0x48. None represents the
/// disabled sentinel. The backend owns the opaque 80-byte native state.
pub struct WriterSlot<B> {
    pub backend: B,
    pub period: u32,
    pub flags: [u8; 2],
}

pub struct ImmediateWriter<B> {
    pub slot: Option<WriterSlot<B>>,
    pub last: [u8; 12],
    pub post_enabled: bool,
}

impl<B> ImmediateWriter<B> {
    /// Normal returns from 0x4e3c5a0. The encoder may leave partial bytes
    /// on error. Only complete lines reach the backend. The return value
    /// indicates handoff, with no guarantee of persistence.
    pub fn write<E>(
        &mut self,
        now: [u8; 12],
        event: &ClaimEvent,
        select: impl FnOnce(&mut Self, [u8; 12]) -> Option<WriterSlot<B>>,
        encode: impl FnOnce(&ClaimEvent, &mut Vec<u8>) -> Result<(), E>,
        submit: impl FnOnce(&mut Option<WriterSlot<B>>, [u8; 12], &[u8]),
        global_enabled: impl FnOnce() -> bool,
        post: impl FnOnce(&mut B),
    ) -> bool {
        let replacement = select(self, now);
        if self.slot.is_none() {
            return false;
        }
        if replacement.is_some() {
            self.slot = replacement;
        }
        let mut line = Vec::with_capacity(128);
        let complete = encode(event, &mut line).is_ok();
        if complete {
            line.push(b'\n');
            submit(&mut self.slot, now, &line);
        }
        self.last = now;
        if self.post_enabled
            && global_enabled()
            && let Some(slot) = self.slot.as_mut()
        {
            post(&mut slot.backend);
        }
        complete
    }
}
