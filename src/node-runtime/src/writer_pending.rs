//! Effect recovery of #115 writer pending cleanup, VA 0x5a55220..0x5a5531e.
//! Addresses are opaque identifiers, never dereferenced. See the RE-012 #3927
//! writer-pending packet for the native-layout and unwind integration limits.

/// The optional chunk allocation at entry offsets +168/+176.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub chunk_capacity: u64,
    pub chunk_pointer: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Unwind(u64),
    Abort,
}

/// Callee contracts. `free` must not unwind. The two drop methods represent
/// native unwind outcomes explicitly; they do not catch Rust panics.
pub trait Cleanup {
    fn free(&mut self, pointer: u64, bytes: u64);
    fn branch(&mut self, entry_address: u64) -> Result<(), u64>;
    fn entry(&mut self, entry_address: u64) -> Result<(), u64>;
}

/// Recover the entire local cleanup sequence. A negative raw capacity selects
/// an inactive union alternative and ignores both address and entry storage.
/// For an active alternative, `entries` supplies the native length's records.
/// It must describe initialized entries; capacity/layout validity is the caller's
/// responsibility. Raw wrapping arithmetic is retained for static boundary tests.
/// This consumes a description, not native allocations or the Rust slice itself.
pub fn release(
    raw_capacity: u64,
    base_address: u64,
    entries: &[Entry],
    cleanup: &mut impl Cleanup,
) -> Result<(), Failure> {
    if (raw_capacity as i64) < 0 {
        return Ok(());
    }
    for (index, entry) in entries.iter().enumerate() {
        if entry.chunk_capacity != 0 && entry.chunk_capacity != 1 << 63 {
            cleanup.free(entry.chunk_pointer, entry.chunk_capacity.wrapping_mul(32));
        }
        let address = base_address.wrapping_add((index as u64).wrapping_mul(296));
        if let Err(token) = cleanup.branch(address) {
            // The faulting entry's branch owns its cleanup; start at its successor.
            for next in index + 1..entries.len() {
                let address = base_address.wrapping_add((next as u64).wrapping_mul(296));
                if cleanup.entry(address).is_err() {
                    return Err(Failure::Abort);
                }
            }
            if raw_capacity != 0 {
                cleanup.free(base_address, raw_capacity.wrapping_mul(296));
            }
            return Err(Failure::Unwind(token));
        }
    }
    if raw_capacity != 0 {
        cleanup.free(base_address, raw_capacity.wrapping_mul(296));
    }
    Ok(())
}
