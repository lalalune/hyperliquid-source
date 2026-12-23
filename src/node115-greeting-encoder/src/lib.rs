//! Successful wire encoding selected by node115 `232b860 -> 2cd6de0`.
//!
//! Names below identify wire variants/offsets, not unproven protocol semantics.
//! This models typed live values, not invalid raw enum tags or native allocation
//! failure/lifetime behavior. See RE-017-node115-greeting-encoder-source.

pub use node115_nested_certificate_decision::sigmap::{Address, SigMap, SigRow, Signature};
pub use node115_varint_buffer_writer::Error;
use node115_varint_buffer_writer::write_u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPart {
    pub at_800: u64,
    pub at_808: u64,
    pub bytes: [u8; 2048],
}

/// The inner wire discriminant is 0, 1, or 2. Hashes are copied as raw bytes.
pub enum Detail {
    Signatures {
        first: [u8; 32],
        left: Vec<Signature>,
        right: Vec<Signature>,
        last: [u8; 32],
    },
    Maps {
        first: [u8; 32],
        left: SigMap,
        right: SigMap,
        last: [u8; 32],
    },
    Fixed(Box<[FixedPart; 3]>),
}

pub enum Greeting {
    Kind0 {
        blob: Vec<u8>,
        at_98: u64,
        detail: Box<Detail>,
    },
    /// Wire order is +18, +8, +10, unlike the native field order.
    Kind1 {
        at_18: u64,
        at_8: u64,
        at_10: u64,
    },
    Kind2,
    Kind3,
    Kind4,
    Kind5,
}

// The size and write passes visit the same fields in wire order.
trait Sink {
    type Failure;
    fn raw(&mut self, bytes: &[u8]) -> Result<(), Self::Failure>;
    fn integer(&mut self, n: u64) -> Result<(), Self::Failure>;
}

impl Sink for Vec<u8> {
    type Failure = Error;
    fn raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.extend_from_slice(bytes);
        Ok(())
    }
    fn integer(&mut self, n: u64) -> Result<(), Error> {
        write_u64(self, n)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeError {
    CounterOverflow,
    CapacityOverflow,
}

struct Counter(u64);

impl Sink for Counter {
    type Failure = SizeError;
    fn raw(&mut self, bytes: &[u8]) -> Result<(), SizeError> {
        self.0 = self
            .0
            .checked_add(bytes.len() as u64)
            .ok_or(SizeError::CounterOverflow)?;
        Ok(())
    }
    fn integer(&mut self, n: u64) -> Result<(), SizeError> {
        // 0x29360e0 commits the marker even when the payload overflows.
        self.0 = self.0.checked_add(1).ok_or(SizeError::CounterOverflow)?;
        let payload = match n {
            0..=250 => 0,
            251..=0xffff => 2,
            0x10000..=0xffff_ffff => 4,
            _ => 8,
        };
        self.0 = self
            .0
            .checked_add(payload)
            .ok_or(SizeError::CounterOverflow)?;
        Ok(())
    }
}

impl Counter {
    fn capacity(self) -> Result<usize, SizeError> {
        isize::try_from(self.0)
            .map(|n| n as usize)
            .map_err(|_| SizeError::CapacityOverflow)
    }
}

/// Allocation request at 0x232b8b9 for a valid typed greeting. Errors
/// distinguish the checked size pass from the wrapper's signed size limit.
pub fn encoded_len(value: &Greeting) -> Result<usize, SizeError> {
    let mut size = Counter(0);
    visit(&mut size, value)?;
    size.capacity()
}

/// Encode a typed greeting with live, valid containers. Ring geometry and
/// ordering must satisfy SigMap's contract (prefer its checked constructor).
/// All 256 recovery-byte values are preserved; this is not a crypto verifier.
/// The writer retains its growth error type. Size overflow panics and initial
/// allocation failure follows Vec's allocation policy.
pub fn encode(value: &Greeting) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(encoded_len(value).expect("greeting size overflow"));
    visit(&mut out, value)?;
    Ok(out)
}

fn visit<S: Sink>(out: &mut S, value: &Greeting) -> Result<(), S::Failure> {
    match value {
        Greeting::Kind0 {
            blob,
            at_98,
            detail,
        } => {
            out.raw(&[0])?;
            out.integer(blob.len() as u64)?;
            out.raw(blob)?;
            out.integer(*at_98)?;
            match detail.as_ref() {
                Detail::Signatures {
                    first,
                    left,
                    right,
                    last,
                } => {
                    out.raw(&[0])?;
                    out.raw(first)?;
                    signatures(out, left)?;
                    signatures(out, right)?;
                    out.raw(last)?;
                }
                Detail::Maps {
                    first,
                    left,
                    right,
                    last,
                } => {
                    out.raw(&[1])?;
                    out.raw(first)?;
                    map(out, left)?;
                    map(out, right)?;
                    out.raw(last)?;
                }
                Detail::Fixed(parts) => {
                    out.raw(&[2])?;
                    for part in parts.iter() {
                        out.integer(part.at_800)?;
                        out.integer(part.at_808)?;
                        out.raw(&part.bytes)?;
                    }
                }
            }
        }
        Greeting::Kind1 { at_18, at_8, at_10 } => {
            out.raw(&[1])?;
            for n in [at_18, at_8, at_10] {
                out.integer(*n)?;
            }
        }
        Greeting::Kind2 => out.raw(&[2])?,
        Greeting::Kind3 => out.raw(&[3])?,
        Greeting::Kind4 => out.raw(&[4])?,
        Greeting::Kind5 => out.raw(&[5])?,
    }
    Ok(())
}

fn signature<S: Sink>(out: &mut S, sig: &Signature) -> Result<(), S::Failure> {
    for word in sig[..64].chunks_exact(8) {
        out.integer(u64::from_le_bytes(word.try_into().unwrap()))?;
    }
    out.raw(&[sig[64]])?;
    Ok(())
}

fn signatures<S: Sink>(out: &mut S, values: &[Signature]) -> Result<(), S::Failure> {
    out.integer(values.len() as u64)?;
    for sig in values {
        signature(out, sig)?;
    }
    Ok(())
}

fn map<S: Sink>(out: &mut S, value: &SigMap) -> Result<(), S::Failure> {
    out.integer(value.len() as u64)?;
    let mut entry = |key: &Address, sig: &Signature| {
        out.raw(key)?;
        signature(out, sig)
    };
    match value {
        SigMap::Tree(tree) => {
            for (key, sig) in tree {
                entry(key, sig)?;
            }
        }
        SigMap::Ring { rows, head, len } => {
            let (before, after) = rows.split_at(*head);
            for row in after.iter().chain(before).take(*len) {
                entry(&row.key, &row.sig)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_failure_boundaries() {
        let mut count = Counter(u64::MAX - 1);
        assert_eq!(count.raw(&[0, 0]), Err(SizeError::CounterOverflow));
        assert_eq!(count.0, u64::MAX - 1);
        assert_eq!(count.integer(251), Err(SizeError::CounterOverflow));
        assert_eq!(count.0, u64::MAX);
        assert_eq!(
            visit(&mut count, &Greeting::Kind2),
            Err(SizeError::CounterOverflow)
        );
        assert_eq!(
            Counter(isize::MAX as u64).capacity(),
            Ok(isize::MAX as usize)
        );
        assert_eq!(
            Counter(isize::MAX as u64 + 1).capacity(),
            Err(SizeError::CapacityOverflow)
        );
    }
}
