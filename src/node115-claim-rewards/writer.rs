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

impl<B> WriterSlot<B> {
    /// Select a replacement for an enabled slot. The builder receives the
    /// packed day and optional hour before the old backend is released.
    /// A daily candidate has no initialized hour in the native result.
    pub fn rotation(
        &self,
        now: [u8; 12],
        build: impl FnOnce(u32, Option<u8>) -> B,
    ) -> Option<Self> {
        let day = u32::from_le_bytes(now[..4].try_into().unwrap());
        let hour = if self.flags[0] == 1 {
            let seconds = u32::from_le_bytes(now[4..8].try_into().unwrap());
            let hour = u8::try_from(seconds / 3600).expect("hour exceeds byte range");
            assert!(hour <= 24, "hour outside recorder range");
            Some(hour)
        } else {
            None
        };
        if self.period == day && hour.is_none_or(|h| h == self.flags[1]) {
            return None;
        }
        Some(Self {
            backend: build(day, hour),
            period: day,
            flags: [u8::from(hour.is_some()), hour.unwrap_or_default()],
        })
    }
}

fn destination(prefix: &str, day: u32, hour: Option<u8>) -> super::alloc::string::String {
    use super::alloc::format;
    // Remove just the two calendar separators, preserving a signed year.
    let mut date = format!("{}", super::LedgerDate(day as i32));
    date.remove(date.len() - 3);
    date.remove(date.len() - 5);
    match hour {
        None => format!("{prefix}/{date}"),
        Some(h) => format!("{prefix}/hourly/{date}/{h}"),
    }
}

impl<B> ImmediateWriter<B> {
    /// Deliver an immediate claim to an enabled rolling writer. The sample
    /// selects the destination while the event carries its own ledger time.
    /// The caller supplies backend operations. No filesystem access here.
    pub fn write_rolling(
        &mut self,
        prefix: &str,
        now: [u8; 12],
        event: &ClaimEvent,
        open: impl FnOnce(&str) -> B,
        submit: impl FnOnce(&mut Option<WriterSlot<B>>, [u8; 12], &[u8]),
        global_enabled: impl FnOnce() -> bool,
        post: impl FnOnce(&mut B),
    ) -> bool {
        self.write(
            now,
            event,
            |writer, sample| {
                writer
                    .slot
                    .as_ref()?
                    .rotation(sample, |day, hour| open(&destination(prefix, day, hour)))
            },
            ClaimEvent::encode_state_ledger,
            submit,
            global_enabled,
            post,
        )
    }
}

/// Projected liner built on rotation (0x14c3b30). A missing buffer
/// represents a prepared destination that has yet to open its file.
pub struct LedgerBackend<B> {
    pub name: super::alloc::string::String,
    pub buffer: Option<B>,
    pub interval: f64,
    pub last_flush: Option<[u8; 12]>,
}

impl<B> LedgerBackend<B> {
    /// Pass the full name to the parent-directory helper. Preparation
    /// failure unwinds before interval lookup or replacement of the old slot.
    pub fn prepare<E: core::fmt::Debug>(
        name: super::alloc::string::String,
        ensure_dirs: impl FnOnce(&str) -> Result<(), E>,
        interval: impl FnOnce() -> f64,
    ) -> Self {
        ensure_dirs(&name).unwrap();
        Self {
            name,
            buffer: None,
            interval: interval(),
            last_flush: None,
        }
    }
}

impl<F> LedgerBackend<(Vec<u8>, bool, F)> {
    /// First access at 0x14c3950. The projected buffer holds pending bytes,
    /// the native +0x30 flag and the caller's file handle. The opener takes
    /// an owned path and the 14 initialized option bytes in target order.
    pub fn buffer_mut<E: core::fmt::Display>(
        &mut self,
        open: impl FnOnce(super::alloc::string::String, [u8; 14]) -> Result<F, E>,
    ) -> &mut (Vec<u8>, bool, F) {
        self.buffer.get_or_insert_with(|| {
            let mut options = [0; 14];
            options[4..8].copy_from_slice(&0o666u32.to_le_bytes());
            options[10] = 1;
            options[12] = 1;
            let file = open(self.name.clone(), options)
                .unwrap_or_else(|error| panic!("{}: {error}", self.name));
            (Vec::with_capacity(16 * 1024), false, file)
        })
    }
}

impl<F> LedgerBackend<(Vec<u8>, bool, F)> {
    /// Post-write flush at 0x4e3c716. The callback follows write(2):
    /// it returns a count within the offered slice or a Linux errno.
    /// Open errors panic. Write errors leave the unsent suffix for retry.
    pub fn post_flush<E: core::fmt::Display>(
        &mut self,
        open: impl FnOnce(super::alloc::string::String, [u8; 14]) -> Result<F, E>,
        mut write: impl FnMut(&mut F, &[u8]) -> Result<usize, i32>,
    ) {
        drain_pending(self.buffer_mut(open), &mut write);
    }

    /// Submit an already terminated ledger line (0x14c37f0). Even a failed
    /// submission reaches the interval check. A failed preflush loses the
    /// incoming line, whereas the older pending suffix remains retryable.
    pub fn submit<E: core::fmt::Display>(
        &mut self,
        now: [u8; 12],
        line: &[u8],
        open: impl FnOnce(super::alloc::string::String, [u8; 14]) -> Result<F, E>,
        mut write: impl FnMut(&mut F, &[u8]) -> Result<usize, i32>,
        due: impl FnOnce(f64, &mut Option<[u8; 12]>, [u8; 12]) -> bool,
    ) {
        let buffer = self.buffer_mut(open);
        let capacity = buffer.0.capacity();
        if line.len() <= capacity - buffer.0.len() || drain_pending(buffer, &mut write) {
            if line.len() < capacity {
                buffer.0.extend_from_slice(line);
            } else {
                buffer.1 = true;
                send_prefix(&mut buffer.2, line, &mut write);
                buffer.1 = false;
            }
        }
        if due(self.interval, &mut self.last_flush, now) {
            drain_pending(self.buffer.as_mut().unwrap(), &mut write);
        }
    }
}

fn send_prefix<F>(
    file: &mut F,
    bytes: &[u8],
    write: &mut impl FnMut(&mut F, &[u8]) -> Result<usize, i32>,
) -> usize {
    let mut sent = 0;
    while sent < bytes.len() {
        match write(file, &bytes[sent..]) {
            Err(4) => continue,
            Err(_) | Ok(0) => break,
            Ok(n) => {
                assert!(n <= bytes.len() - sent);
                sent += n;
            }
        }
    }
    sent
}

fn drain_pending<F>(
    (bytes, writing, file): &mut (Vec<u8>, bool, F),
    write: &mut impl FnMut(&mut F, &[u8]) -> Result<usize, i32>,
) -> bool {
    if !bytes.is_empty() {
        *writing = true;
        let sent = send_prefix(file, bytes, write);
        *writing = false;
        bytes.drain(..sent);
    }
    bytes.is_empty()
}

impl<F> LedgerBackend<(Vec<u8>, bool, F)> {
    /// Submit using the recorder clock. A due sample is recorded even if
    /// the ensuing write fails. Samples must be valid packed UTC values.
    pub fn submit_timed<E: core::fmt::Display>(
        &mut self,
        now: [u8; 12],
        line: &[u8],
        open: impl FnOnce(super::alloc::string::String, [u8; 14]) -> Result<F, E>,
        write: impl FnMut(&mut F, &[u8]) -> Result<usize, i32>,
    ) {
        self.submit(now, line, open, write, |interval, last, sample| {
            if let Some(previous) = *last
                && flush_deadline(previous, interval) >= sample_key(sample)
            {
                return false;
            }
            *last = Some(sample);
            true
        });
    }
}

fn sample_key(sample: [u8; 12]) -> (i32, u32, u32) {
    (
        i32::from_le_bytes(sample[..4].try_into().unwrap()),
        u32::from_le_bytes(sample[4..8].try_into().unwrap()),
        u32::from_le_bytes(sample[8..].try_into().unwrap()),
    )
}

fn flush_deadline(previous: [u8; 12], interval: f64) -> (i32, u32, u32) {
    let (date, seconds, nanos) = sample_key(previous);
    let duration = core::time::Duration::from_secs_f64(interval);
    let ns = duration.as_nanos().min(i64::MAX as u128) as i64;
    let (time, carry) =
        super::LedgerTime { seconds, nanos }.shift(ns / 1_000_000_000, (ns % 1_000_000_000) as i32);
    // The signed nanosecond clamp limits the carry to under 293 years.
    let mut year = date >> 13;
    let mut ordinal = ((date >> 4) & 511) + (carry / 86400) as i32;
    let mut flags = date & 15;
    while ordinal > 366 - (flags >> 3) {
        ordinal -= 366 - (flags >> 3);
        year += 1;
        if year > 262142 {
            return (0x7fffd6de, 86399, 999_999_999);
        }
        let weekday = (flags & 7) - 1 + 2 - (flags >> 3);
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        flags = (i32::from(!leap) << 3) | (1 + weekday % 7);
    }
    (year << 13 | ordinal << 4 | flags, time.seconds, time.nanos)
}

impl<F> LedgerBackend<(Vec<u8>, bool, F)> {
    /// Retire the old destination on rotation (0x4e507b0). Even an unused
    /// destination opens. Buffered writer destruction makes one last attempt
    /// on the unsent suffix before the handle is released.
    pub fn retire<E: core::fmt::Display>(
        mut self,
        open: impl FnOnce(super::alloc::string::String, [u8; 14]) -> Result<F, E>,
        mut write: impl FnMut(&mut F, &[u8]) -> Result<usize, i32>,
        close: impl FnOnce(F),
    ) {
        self.post_flush(open, &mut write);
        let mut buffer = self.buffer.take().unwrap();
        if !buffer.1 {
            drain_pending(&mut buffer, &mut write);
        }
        let (bytes, _, file) = buffer;
        drop(bytes);
        close(file);
    }
}
