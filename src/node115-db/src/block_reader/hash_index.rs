//! Independently recovered #115 data-block hash annex. This is an accelerator:
//! a bucket is a restart hint, not a proof that a key exists.

/// The non-cryptographic hash called by both annex Add and Lookup.
pub fn key_hash(key: &[u8]) -> u32 {
    hash_with_seed(key, 0x18d)
}

/// Complete seed-parameterized helper at #115 ELF VA 0x61c34a0.
/// The annex callers specialize the third SysV argument to 0x18d.
pub fn hash_with_seed(key: &[u8], seed: u32) -> u32 {
    const M: u32 = 0xc6a4_a793;
    let mut h = (key.len() as u32).wrapping_mul(M) ^ seed;
    let mut words = key.chunks_exact(4);
    for word in &mut words {
        h = h
            .wrapping_add(u32::from_le_bytes(word.try_into().unwrap()))
            .wrapping_mul(M);
        h ^= h >> 16;
    }
    let tail = words.remainder();
    if !tail.is_empty() {
        for (shift, byte) in tail.iter().enumerate() {
            h = h.wrapping_add((*byte as i8 as u32).wrapping_shl(8 * shift as u32));
        }
        h = h.wrapping_mul(M);
        h ^= h >> 24;
    }
    h
}

/// Model cvttsd2si followed by low-u16 narrowing and setting bit zero.
/// Rust's saturating float cast alone would differ for NaN and overflow.
fn bucket_count(accumulator: f64) -> u16 {
    let truncated = accumulator.trunc();
    let native = if truncated >= i32::MIN as f64 && truncated <= i32::MAX as f64 {
        truncated as i32
    } else {
        i32::MIN
    };
    (native as u16) | 1
}

#[derive(Clone, Debug)]
pub struct HashIndexBuilder {
    increment: f64,
    accumulator: f64,
    enabled: bool,
    entries: Vec<(u32, u8)>,
}

impl HashIndexBuilder {
    /// Construct the hash-enabled mode. Nonpositive ratios use the observed
    /// 4/3 default. NaN follows the division path, as in the native constructor.
    pub fn new(utilization_ratio: f64) -> Self {
        Self {
            increment: if utilization_ratio <= 0.0 {
                4.0 / 3.0
            } else {
                1.0 / utilization_ratio
            },
            accumulator: 0.0,
            enabled: true,
            entries: Vec::new(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }
    pub fn bucket_count(&self) -> u16 {
        bucket_count(self.accumulator)
    }

    /// Native Add does not consult the enable flag: its caller does. A restart
    /// above 253 disables the annex without recording the key or incrementing.
    pub fn add(&mut self, user_key: &[u8], restart: u64) {
        if restart > 253 {
            self.enabled = false;
            return;
        }
        self.entries.push((key_hash(user_key), restart as u8));
        self.accumulator += self.increment;
    }

    /// Native annex Reset re-enables itself. The enclosing BlockBuilder only
    /// invokes it while enabled; callers must preserve that outer sticky gate.
    pub fn reset(&mut self) {
        self.accumulator = 0.0;
        self.enabled = true;
        self.entries.clear();
    }

    /// Append buckets and their little-endian u16 count. As in native Finish,
    /// the caller must check enabled and the enclosing block's size limit.
    pub fn append_to(&self, output: &mut Vec<u8>) {
        let count = self.bucket_count();
        let mut buckets = vec![255; count as usize];
        for &(hash, restart) in &self.entries {
            let slot = &mut buckets[(hash % count as u32) as usize];
            if *slot == 255 {
                *slot = restart;
            } else if *slot != restart {
                *slot = 254;
            }
        }
        output.extend_from_slice(&buckets);
        output.extend_from_slice(&count.to_le_bytes());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookupHint {
    Restart(u8),
    Collision,
    Empty,
}

/// Borrowed native annex view. Parsing receives bytes ending at the annex
/// count, before the enclosing block's restart/type trailer.
#[derive(Clone, Copy, Debug)]
pub struct HashIndex<'a> {
    buckets: &'a [u8],
}

impl<'a> HashIndex<'a> {
    /// Return preceding block bytes and the annex. Bounds/zero checks are safe
    /// Rust guards; native Init assumes a valid u16-sized enclosing region.
    pub fn split_from(bytes: &'a [u8]) -> Option<(&'a [u8], Self)> {
        if bytes.len() > u16::MAX as usize {
            return None;
        }
        let (data, count) = bytes.split_last_chunk::<2>()?;
        let count = u16::from_le_bytes(*count) as usize;
        if count == 0 {
            return None;
        }
        let offset = data.len().checked_sub(count)?;
        let (prefix, buckets) = data.split_at(offset);
        Some((prefix, Self { buckets }))
    }

    pub fn lookup(self, user_key: &[u8]) -> LookupHint {
        match self.buckets[key_hash(user_key) as usize % self.buckets.len()] {
            255 => LookupHint::Empty,
            254 => LookupHint::Collision,
            restart => LookupHint::Restart(restart),
        }
    }
}
