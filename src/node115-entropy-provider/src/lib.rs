//! Node #115 entropy provider `0x17718f0..0x1771bdc` over a scripted OS.
//!
//! Target: Linux x86-64 node #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//! Evidence: `research/work-items/RE-001-node115-entropy-provider-emulation`
//! interprets the complete FDE with hooked import slots, and
//! `research/work-items/RE-001-node115-entropy-provider-rust` replays its 53
//! rows through this crate. The reseed helper `0x5bb9850` calls the body
//! through slot `0x64e22f8` at `0x5bb987c`; [`entropy_outcome`] maps that
//! call to the `EntropyOutcome` of `node115-rng-buffer-selection`.
//!
//! Every import the body calls (the `syscall` probe and fill,
//! `__errno_location`, the mutex, `open`, `poll`, `close` and `read`) is an
//! [`Os`] call, so this crate never touches a device, the kernel or OS
//! entropy. Errno values are inputs. Addresses are ELF virtual addresses.
#![no_std]
#![forbid(unsafe_code)]

use core::ffi::CStr;
use node115_rng_buffer_selection::EntropyOutcome;

/// Load-time value of both cache words (`.data` `0x64f06b0`, `0x64f06b8`).
pub const UNINIT: u64 = u64::MAX;
/// `syscall` number of both getrandom calls (`mov edi,0x13e` at `0x1771949`
/// and `0x1771994`).
pub const SYS_GETRANDOM: i64 = 318;
/// Flags argument of both getrandom calls (`xor ecx,ecx` at `0x1771954` and
/// `0x17719a0`).
pub const GETRANDOM_FLAGS: u32 = 0;
/// Status when errno is 0 or negative after a failed call (`0x1771931`,
/// `0x1771a36`, `0x1771ad2`, `0x1771b42`, `0x1771bb6`).
pub const ERRNO_NOT_POSITIVE: u32 = 0x8000_0001;
/// Status for a zero return, a negative return other than -1, or a return
/// larger than the remaining length (`0x1771a8a`).
pub const UNEXPECTED_RETURN: u32 = 0x8000_0002;
/// Path at `0x44d736`, opened and polled once before a descriptor is cached.
pub const RANDOM_PATH: &CStr = c"/dev/random";
/// Path at `0x448da3`; its descriptor is the one cached and read.
pub const URANDOM_PATH: &CStr = c"/dev/urandom";
/// Flags of both `open` calls (`0x1771abc`, `0x1771b2c`).
pub const OPEN_FLAGS: i32 = 0x80000;
/// Length of the reseed helper's request: `0x5bb9868..0x5bb9870` zero 32
/// stack bytes and `0x5bb9877 mov esi,0x20` passes the length.
pub const SEED_BYTES: usize = 32;
/// `events` of the stack poll record (`0x1771ae1`); `revents` starts at 0.
pub const POLL_EVENTS: i16 = 1;
/// Timeout of every poll call (`0x1771af3`, `0x1771b92`); `nfds` is 1.
pub const POLL_TIMEOUT: i32 = -1;

const EPERM: i32 = 1;
const EINTR: u32 = 4;
const EAGAIN: i32 = 11;
const ENOSYS: i32 = 38;

/// The two process-wide cache words. Both start as [`UNINIT`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Caches {
    /// `0x64f06b0`: 0 selects the device path; any other value except
    /// [`UNINIT`] selects getrandom. The probe stores 0 or 1.
    pub has_getrandom: u64,
    /// `0x64f06b8`: the zero-extended `/dev/urandom` descriptor. Only its low
    /// 32 bits reach `read`.
    pub fd: u64,
}

impl Caches {
    pub const fn new() -> Self {
        Self {
            has_getrandom: UNINIT,
            fd: UNINIT,
        }
    }
}

impl Default for Caches {
    fn default() -> Self {
        Self::new()
    }
}

/// Which cache word a store reported through [`Os::stored`] wrote.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cache {
    /// The probe result store `0x17719cd`.
    HasGetrandom,
    /// The descriptor publication `0x1771b4e`.
    Fd,
}

/// The eight import slots the body calls. Implementations return results and
/// errno values; the provider inspects nothing else.
pub trait Os {
    /// `syscall(SYS_GETRANDOM, dest, dest.len(), GETRANDOM_FLAGS)` through
    /// slot `0x64e06b8`. The whole 64-bit result is tested. The availability
    /// probe passes an empty slice (the target passes pointer 1, length 0).
    fn getrandom(&mut self, dest: &mut [u8]) -> isize;
    /// The `i32` at `__errno_location()` (slot `0x64dffc8`), read once after
    /// each failed call.
    fn errno(&mut self) -> i32;
    /// `pthread_mutex_lock(0x64ffec8)` (slot `0x64e2300`); the result is not
    /// read. The body reads the descriptor cache again after this returns
    /// (`0x1771a01`), so an implementation can model another thread's
    /// publication by storing a descriptor into `fd`.
    fn lock(&mut self, fd: &mut u64);
    /// `pthread_mutex_unlock(0x64ffec8)` (slot `0x64e2308`); the result is
    /// not read.
    fn unlock(&mut self);
    /// `open(path, flags)` through slot `0x64e2318`; only EAX is consumed.
    fn open(&mut self, path: &CStr, flags: i32) -> i32;
    /// `poll(&{fd, events, 0}, 1, timeout)` through slot `0x64e2320`; only
    /// EAX is consumed.
    fn poll(&mut self, fd: i32, events: i16, timeout: i32) -> i32;
    /// `close(fd)` through slot `0x64dfe78`; the result is not read.
    fn close(&mut self, fd: i32);
    /// `read(fd, dest, dest.len())` through slot `0x64e2310`. The whole 64-bit
    /// result is tested.
    fn read(&mut self, fd: i32, dest: &mut [u8]) -> isize;
    /// Observation point after `fill` wrote `value` into a cache word. It is
    /// not an import; the default does nothing.
    fn stored(&mut self, _cache: Cache, _value: u64) {}
}

/// Fill `dest` and return the provider status: 0, a positive errno other
/// than 4, [`ERRNO_NOT_POSITIVE`] or [`UNEXPECTED_RETURN`].
///
/// Status 0 means the returns covered `dest` exactly, in order. A nonzero
/// status can follow partial or complete writes, so `dest` is meaningful only
/// on status 0. An empty `dest` still probes and initializes the caches.
pub fn fill(caches: &mut Caches, os: &mut impl Os, dest: &mut [u8]) -> u32 {
    // `0x1771904..0x177190f`: only UNINIT probes.
    if caches.has_getrandom == UNINIT {
        let available = probe(os);
        caches.has_getrandom = available;
        os.stored(Cache::HasGetrandom, available);
    }
    // `0x1771911`, `0x17719d4`: only 0 selects the device path.
    if caches.has_getrandom != 0 {
        return fill_loop(os, Source::GetRandom, dest);
    }
    if caches.fd == UNINIT {
        os.lock(&mut caches.fd);
        // Double-checked under the mutex (`0x1771a01..0x1771a0c`).
        if caches.fd == UNINIT {
            match open_device(os) {
                Ok(fd) => {
                    // `0x1771b4c mov eax,eax` zero-extends the descriptor,
                    // which is stored before the unlock at `0x1771b5c`.
                    let word = u64::from(fd.cast_unsigned());
                    caches.fd = word;
                    os.stored(Cache::Fd, word);
                }
                Err(status) => {
                    // `0x1771bc9..0x1771bda`.
                    os.unlock();
                    return status;
                }
            }
        }
        os.unlock();
    }
    // `0x1771a49 mov edi,r15d`: only the low 32 bits of the cache.
    fill_loop(os, Source::Device(caches.fd as u32 as i32), dest)
}

/// The reseed helper's use of the provider (`0x5bb9868..0x5bb9884`): fill a
/// zeroed 32-byte buffer, then branch only on EAX (`0x5bb9882 test eax,eax`).
/// Status 0 yields the buffer as [`EntropyOutcome::Seed`]
/// (`0x5bb98e7..0x5bb98f5` copy it). Any nonzero status yields
/// [`EntropyOutcome::Unavailable`]; the helper keeps the status only in a
/// 4-byte box that it frees again (`0x5bb9886..0x5bb98a8`). Allocation
/// failure of that box (`0x5bb9933`) is outside this adapter.
pub fn entropy_outcome(caches: &mut Caches, os: &mut impl Os) -> EntropyOutcome {
    let mut seed = [0; SEED_BYTES];
    match fill(caches, os, &mut seed) {
        0 => EntropyOutcome::Seed(seed),
        _ => EntropyOutcome::Unavailable,
    }
}

#[derive(Clone, Copy)]
enum Source {
    GetRandom,
    Device(i32),
}

/// `0x177198e..0x17719cd`: any non-negative result yields 1. A negative
/// result reads errno; 38 and 1 yield 0, and every other value, including 0
/// and negative ones, yields 1.
fn probe(os: &mut impl Os) -> u64 {
    if os.getrandom(&mut []) >= 0 {
        return 1;
    }
    let errno = os.errno();
    u64::from(errno <= 0 || (errno != ENOSYS && errno != EPERM))
}

/// The getrandom loop `0x1771940..0x1771989` and the read loop
/// `0x1771a40..0x1771a85` share this shape.
fn fill_loop(os: &mut impl Os, source: Source, dest: &mut [u8]) -> u32 {
    let mut filled = 0;
    while filled < dest.len() {
        let rest = &mut dest[filled..];
        let result = match source {
            Source::GetRandom => os.getrandom(rest),
            Source::Device(fd) => os.read(fd, rest),
        };
        if result > 0 {
            // `sub rbx,rax; jb` rejects a count above the remaining length.
            let count = result.unsigned_abs();
            if count > rest.len() {
                return UNEXPECTED_RETURN;
            }
            filled += count;
        } else if result != -1 {
            return UNEXPECTED_RETURN;
        } else {
            let status = errno_status(os);
            if status != EINTR {
                return status;
            }
        }
    }
    0
}

/// `0x1771a94..0x1771b47` and the poll retry `0x1771b7c..0x1771bc7`.
fn open_device(os: &mut impl Os) -> Result<i32, u32> {
    let random = open_retrying(os, RANDOM_PATH)?;
    while os.poll(random, POLL_EVENTS, POLL_TIMEOUT) < 0 {
        let errno = os.errno();
        if errno <= 0 || (errno != EAGAIN && errno != EINTR as i32) {
            os.close(random);
            return Err(if errno <= 0 {
                ERRNO_NOT_POSITIVE
            } else {
                errno.cast_unsigned()
            });
        }
    }
    os.close(random);
    open_retrying(os, URANDOM_PATH)
}

/// Both open loops retry only errno 4.
fn open_retrying(os: &mut impl Os, path: &CStr) -> Result<i32, u32> {
    loop {
        let fd = os.open(path, OPEN_FLAGS);
        if fd >= 0 {
            return Ok(fd);
        }
        let status = errno_status(os);
        if status != EINTR {
            return Err(status);
        }
    }
}

/// `test eax,eax; cmovle eax,ebp` with `ebp = 0x80000001`.
fn errno_status(os: &mut impl Os) -> u32 {
    let errno = os.errno();
    if errno > 0 {
        errno.cast_unsigned()
    } else {
        ERRNO_NOT_POSITIVE
    }
}
