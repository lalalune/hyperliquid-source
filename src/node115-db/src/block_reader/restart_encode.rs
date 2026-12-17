//! Binary-search block construction from #115 0x612a1b0 and 0x6129c10.
//! Rust ownership and allocation are authored; hash-index annexes are excluded.
use node115_block_handle_codec::encode_varint64;

/// Prefix-compressed entries followed by little-endian restart offsets/count.
/// Key ordering and the meaning/availability of delta values belong to callers.
#[derive(Debug)]
pub struct RestartBlockEncoder {
    restart_interval: i32,
    share_keys: bool,
    delta_values: bool,
    entries_since_restart: i32,
    previous_key: Vec<u8>,
    bytes: Vec<u8>,
    restarts: Vec<u32>,
}

impl RestartBlockEncoder {
    /// Positive intervals are the supported native builder precondition.
    /// Rejecting invalid configuration is an authored API guard.
    pub fn new(restart_interval: i32, share_keys: bool, delta_values: bool) -> Option<Self> {
        if restart_interval <= 0 {
            return None;
        }
        Some(Self {
            restart_interval,
            share_keys,
            delta_values,
            entries_since_restart: 0,
            previous_key: Vec::new(),
            bytes: Vec::new(),
            restarts: vec![0],
        })
    }

    /// Append the chosen value and return the shared-key count.
    ///
    /// Delta mode uses two header varints and selects `delta` only when the
    /// shared count is nonzero. Other entries use `absolute`. Ordinary mode
    /// adds the absolute value length as a third header varint. No fallback is
    /// invented for empty delta slices. Sizes/offsets are narrowed to u32 on
    /// the wire, as in the native code; full slices are appended. Callers must
    /// keep blocks and lengths representable to produce a readable SST block.
    pub fn append(&mut self, key: &[u8], absolute: &[u8], delta: &[u8]) -> usize {
        let shared = if self.entries_since_restart >= self.restart_interval {
            self.restarts.push(self.bytes.len() as u32);
            self.entries_since_restart = 0;
            0
        } else if self.share_keys {
            self.previous_key
                .iter()
                .zip(key)
                .take_while(|(left, right)| left == right)
                .count()
        } else {
            0
        };
        encode_varint64(shared as u32 as u64, &mut self.bytes);
        encode_varint64((key.len() - shared) as u32 as u64, &mut self.bytes);
        if !self.delta_values {
            encode_varint64(absolute.len() as u32 as u64, &mut self.bytes);
        }
        self.bytes.extend_from_slice(&key[shared..]);
        let value = if self.delta_values && shared != 0 {
            delta
        } else {
            absolute
        };
        self.bytes.extend_from_slice(value);
        self.entries_since_restart += 1;
        if self.share_keys {
            self.previous_key.clear();
            self.previous_key.extend_from_slice(key);
        }
        shared
    }

    /// Consume the builder to prevent appending after the restart footer.
    /// Empty builders still emit the initial zero restart and count one.
    pub fn finish(mut self) -> Vec<u8> {
        for offset in &self.restarts {
            self.bytes.extend_from_slice(&offset.to_le_bytes());
        }
        self.bytes
            .extend_from_slice(&(self.restarts.len() as u32).to_le_bytes());
        self.bytes
    }
}
