//! Size pass for normalized certificate fields. On overflow, leave the
//! counter at the last successful store and report None at the host boundary.
use super::{Signature, TimeoutRow};

struct Counter<'a>(&'a mut u64);

impl Counter<'_> {
    fn add(&mut self, bytes: u64) -> Option<()> {
        *self.0 = self.0.checked_add(bytes)?;
        Some(())
    }

    fn integer(&mut self, value: u64) -> Option<()> {
        self.add(1)?;
        match value {
            0..=250 => Some(()),
            251..=65535 => self.add(2),
            65536..=4294967295 => self.add(4),
            _ => self.add(8),
        }
    }

    fn signature(&mut self, signature: &Signature) -> Option<()> {
        for word in signature[..64].chunks_exact(8) {
            self.integer(u64::from_le_bytes(word.try_into().unwrap()))?;
        }
        self.add(1)
    }

    fn timeouts(&mut self, rows: &[TimeoutRow]) -> Option<()> {
        self.integer(rows.len() as u64)?;
        for row in rows {
            self.add(20)?;
            self.integer(row.value)?;
            self.signature(&row.signature)?;
        }
        Some(())
    }
}

/// Count the timeout collection including its length prefix, in writer order.
/// None marks the native overflow branch. Earlier counter updates survive.
pub fn count_timeout_bytes(counter: &mut u64, rows: &[TimeoutRow]) -> Option<()> {
    Counter(counter).timeouts(rows)
}
