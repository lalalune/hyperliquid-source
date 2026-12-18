//! Native-layout range collector model for node #115 FDE 0x22b3160.
//! Compile with overflow-checks enabled, as in the authenticated target profile.
//! The complete 312-byte rebuild remains unmatched; this is not identity evidence.
//! The opaque words model offsets only, not recovered metadata fields.


#[repr(C)]
pub struct PdiCollectMeta {
    opaque: [u64; 10],
    pdi: u64,
}

impl PdiCollectMeta {
    pub fn new(pdi: u64) -> Self {
        Self { opaque: [0; 10], pdi: pdi }
    }

    #[inline(never)]
    pub fn collect(&self, start: u64, end: u64) -> Vec<u64> {
        (start..end).map(|index| self.pdi * 10_000 + index).collect()
    }
}
