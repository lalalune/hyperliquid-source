use node115_twap_action_wire::Error;

/// Length-only projection of #115's string writer at ELF VA 0x41c6610.
/// The header uses the low 32 bits even when the payload count exceeds u32.
/// Inspecting that case requires no allocation or oversized string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StringPlan {
    header: [u8; 5],
    used: usize,
    payload_len: u64,
}

impl StringPlan {
    pub fn native(payload_len: u64) -> Self {
        let n = payload_len as u32;
        let [a, b, c, d] = n.to_be_bytes();
        let (header, used) = match n {
            0..=31 => ([0xa0 | d, 0, 0, 0, 0], 1),
            32..=255 => ([0xd9, d, 0, 0, 0], 2),
            256..=65535 => ([0xda, c, d, 0, 0], 3),
            _ => ([0xdb, a, b, c, d], 5),
        };
        Self {
            header,
            used,
            payload_len,
        }
    }

    pub fn header(&self) -> &[u8] {
        &self.header[..self.used]
    }

    pub fn payload_len(&self) -> u64 {
        self.payload_len
    }

    /// The owned encoder only emits headers that describe the whole payload.
    pub fn checked_header(&self) -> Result<&[u8], Error> {
        u32::try_from(self.payload_len).map_err(|_| Error::StringTooLong)?;
        Ok(self.header())
    }
}
