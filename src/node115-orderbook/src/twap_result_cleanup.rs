//! Result cleanup at #115 ELF VA 0x5a4a6f0, called by the TWAP result reducer.
//!
//! Addresses are opaque handles supplied by a runtime, never dereferenced here.
//! This recovers the complete dispatcher and its two allocation unwind guards;
//! nested destructors and allocator behavior remain runtime responsibilities.
//! Reads require valid native-layout objects. Allocator callbacks must not panic.

/// External operations at the native dispatcher boundary.
pub trait Runtime {
    fn read_u64(&self, address: u64) -> u64;
    fn read_u8(&self, address: u64) -> u8;
    fn read_u16(&self, address: u64) -> u16;
    /// Native 0x5a4b8f0.
    fn drop_nested(&mut self, address: u64);
    /// Native 0x5a543f0.
    fn drop_other(&mut self, address: u64);
    fn drop_indirect(&mut self, function: u64, address: u64);
    /// Native allocator slot 0x64df4a0: pointer, size, alignment flags.
    fn deallocate(&mut self, address: u64, size: u64, flags: u32);
}

const NICHE: u64 = 1 << 63;

fn release<R: Runtime>(rt: &mut R, root: u64, size_offset: u64, ptr_offset: u64, scale: u32) {
    let size = rt.read_u64(root + size_offset);
    if size != 0 {
        let ptr = rt.read_u64(root + ptr_offset);
        rt.deallocate(ptr, size.wrapping_shl(scale), 0);
    }
}

enum Allocation {
    Box40,
    Vtable(u64),
}

// Native landing pads 0x5a4a9f4 and 0x5a4aa1f release the owned allocation
// before resuming an unwind from its nested destructor. On both paths the
// vtable size/alignment are read AFTER the callback, not snapshotted before it.
struct Guard<'a, R: Runtime> {
    rt: &'a mut R,
    ptr: u64,
    allocation: Allocation,
}

impl<R: Runtime> Drop for Guard<'_, R> {
    fn drop(&mut self) {
        match self.allocation {
            Allocation::Box40 => self.rt.deallocate(self.ptr, 40, 0),
            Allocation::Vtable(table) => {
                let size = self.rt.read_u64(table + 8);
                if size != 0 {
                    let align = self.rt.read_u64(table + 16);
                    let flags = if align > size || align >= 17 {
                        align.trailing_zeros()
                    } else {
                        0
                    };
                    self.rt.deallocate(self.ptr, size, flags);
                }
            }
        }
    }
}

fn drop_dynamic<R: Runtime>(rt: &mut R, ptr: u64, table: u64) {
    let guard = Guard {
        rt,
        ptr,
        allocation: Allocation::Vtable(table),
    };
    let function = guard.rt.read_u64(table);
    if function != 0 {
        guard.rt.drop_indirect(function, ptr);
    }
}

/// Release one native-layout result through the supplied runtime.
///
/// This is a consuming operation: the caller must prevent a second cleanup of
/// the same owned payload. It does not clear the record (neither does #115).
/// No claim is made for invalid pointers, malformed vtables or double cleanup.
pub fn cleanup<R: Runtime>(rt: &mut R, root: u64) {
    match rt.read_u16(root) {
        61 | 200 | 392 => {
            let size = rt.read_u64(root + 8);
            if (size as i64) > 0 {
                let ptr = rt.read_u64(root + 16);
                rt.deallocate(ptr, size, 0);
            }
        }
        62 | 82 | 104 | 134 | 135 | 189 | 199 | 240 | 263 | 265 | 367 | 381 => {
            release(rt, root, 8, 16, 0);
        }
        126 | 137 => {
            let ptr = rt.read_u64(root + 8);
            let table = rt.read_u64(ptr);
            let function = rt.read_u64(table);
            rt.drop_indirect(function, ptr);
        }
        192 => match rt.read_u8(root + 8) {
            0 | 1 => rt.drop_nested(root + 16),
            5 | 6 => release(rt, root, 16, 24, 0),
            _ => (),
        },
        193 => {
            let word = rt.read_u64(root + 8);
            let tag = if (word as i64) < 0 { word ^ NICHE } else { 4 };
            match tag {
                0 => rt.drop_nested(root + 24),
                1..=3 => (),
                _ => release(rt, root, 8, 16, 0),
            }
        }
        194 => {
            let ptr = rt.read_u64(root + 8);
            let guard = Guard {
                rt,
                ptr,
                allocation: Allocation::Box40,
            };
            match guard.rt.read_u64(ptr) {
                0 => release(guard.rt, ptr, 16, 8, 0),
                1 => guard.rt.drop_nested(ptr + 8),
                _ => (),
            }
        }
        215 | 216 => release(rt, root, 16, 24, 0),
        261 => {
            release(rt, root, 8, 16, 0);
            release(rt, root, 32, 40, 4);
        }
        352 => match rt.read_u8(root + 16) {
            3 => {
                let word = rt.read_u64(root + 32);
                let tag = word.checked_sub(38).unwrap_or(11);
                match tag {
                    0..=10 | 12 => (),
                    11 => rt.drop_other(root + 32),
                    _ => {
                        let ptr = rt.read_u64(root + 40);
                        let table = rt.read_u64(root + 48);
                        drop_dynamic(rt, ptr, table);
                    }
                }
            }
            15 => rt.drop_other(root + 32),
            21 | 27 | 29 | 30 => release(rt, root, 24, 32, 0),
            31 => release(rt, root, 32, 40, 0),
            34 => {
                let size = rt.read_u64(root + 64);
                if size != NICHE && size != 0 {
                    let ptr = rt.read_u64(root + 72);
                    rt.deallocate(ptr, size, 0);
                }
                let tag = rt.read_u64(root + 40);
                if tag != 0 && tag != 2 {
                    release(rt, root, 56, 48, 0);
                }
            }
            36..=255 => {
                let ptr = rt.read_u64(root + 24);
                let table = rt.read_u64(root + 32);
                drop_dynamic(rt, ptr, table);
            }
            _ => (),
        },
        _ => (),
    }
}
