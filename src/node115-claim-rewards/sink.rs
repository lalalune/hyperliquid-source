use super::ClaimEvent;
use super::alloc::vec::Vec;

const DISABLED: u64 = 1 << 63;

/// Projection of the recorder at handler state +0x7c0.
/// The queue replaces native pointer/length storage. A nonnegative mode
/// word is a capacity in the image, not a second source of Vec capacity.
pub struct EventSink {
    pub recorder_word: u64,   // +0x798
    pub mode_word: u64,       // +0x848
    pub block_number: u64,    // +0xb50
    pub block_time: [u8; 12], // +0xb58
    pub delay: bool,          // +0xb68
    pub queue: Vec<ClaimEvent>,
}

#[derive(Debug)]
pub enum Delivery {
    Disabled,
    Buffered,
    MissingBlockTime,
    Immediate {
        now: [u8; 12],
        event: ClaimEvent,
    },
    Group {
        now: [u8; 12],
        block: u64,
        time: [u8; 12],
        event: ClaimEvent,
    },
}

impl EventSink {
    /// Advance to the next writer boundary. The first clock sample is taken
    /// even when buffering or discarding a record for missing block time.
    /// The delay callback models the checked 100 ms timestamp adjustment.
    pub fn send(
        &mut self,
        event: ClaimEvent,
        mut clock: impl FnMut() -> [u8; 12],
        add_delay: impl FnOnce([u8; 12]) -> Option<[u8; 12]>,
    ) -> Delivery {
        if self.recorder_word == DISABLED {
            return Delivery::Disabled;
        }
        let now = clock();
        if self.mode_word == DISABLED {
            return Delivery::Immediate { now, event };
        }
        if self.mode_word <= DISABLED + 1 {
            self.queue.push(event);
            self.mode_word = self.queue.capacity() as u64;
            return Delivery::Buffered;
        }
        if self.block_time[..4] == [0; 4] {
            return Delivery::MissingBlockTime;
        }
        let now = clock();
        let now = if self.delay {
            // The date conversion's failure path selects the maximum time.
            add_delay(now).unwrap_or_else(|| {
                let mut bytes = [0; 12];
                bytes[..4].copy_from_slice(&0x7fffd6deu32.to_le_bytes());
                bytes[4..8].copy_from_slice(&86399u32.to_le_bytes());
                bytes[8..].copy_from_slice(&999999999u32.to_le_bytes());
                bytes
            })
        } else {
            now
        };
        Delivery::Group {
            now,
            block: self.block_number,
            time: self.block_time,
            event,
        }
    }
}
