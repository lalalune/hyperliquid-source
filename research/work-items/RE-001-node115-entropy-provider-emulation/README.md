# RE-001: emulate the #115 entropy provider 0x17718f0 and map its status codes and 32-byte fill contract

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `74956ac000620c692e3a6a5d251fd8aa8e857cdf`
- Claim status: observation (interpreted target bytes with hooked imports).
  No Rust code changes.
- Scope included and excluded: the complete FDE `0x17718f0..0x1771bdc`
  (748 bytes, 202 instructions), which the reseed helper calls through slot
  `0x64e22f8` at `0x5bb987c`. Excluded: the libc and kernel bodies behind the
  eight import slots, real concurrency (one scripted race only), entropy
  quality, and every other caller.

## Reproduce

From the repository root, with the hydrated pinned artifact, Python 3.12.3
and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-node115-entropy-provider-emulation/verify.py
```

`verify.py` re-derives every row and fact from the ELF bytes and fails on any
difference from [vectors.tsv](vectors.tsv) or
[verification.json](verification.json); `--write` regenerates both after
review. It runs in under a second. The captured node is never executed:
`tools/x86_115.py` interprets the body. Each import slot holds a hook pointer.
The hook records its arguments and returns the case's scripted result. No
syscall, device or OS entropy is used. Fill bytes are the counter pattern
`0x5a + 7n`, not entropy.

## Static facts

`verify.py` checks the exact FDE extent and a complete Capstone partition.
The body SHA-256 `c39ac07f…` equals the RE-002 entropy-bindings record for
this extent. All eight slots are `R_X86_64_GLOB_DAT` with addend 0:
`0x64e06b8 syscall`, `0x64dffc8 __errno_location`, `0x64e2300
pthread_mutex_lock`, `0x64e2308 pthread_mutex_unlock`, `0x64e2310 read`,
`0x64e2318 open`, `0x64e2320 poll` and `0x64dfe78 close`. The availability
cache `0x64f06b0` and the descriptor cache `0x64f06b8` are in `.data`, and
both hold `0xffffffffffffffff` (UNINIT) in the file. The mutex `0x64ffec8`
is in `.bss`. The path strings are `/dev/random` at `0x44d736` and
`/dev/urandom` at `0x448da3`.

## Observations

61 cases cover the probe, the getrandom loop, the cached-descriptor read loop
and descriptor initialization. 196 of 202 instructions execute. The other six
(`0x1771938`, `0x177196e`, `0x1771a3d`, `0x1771a64`, `0x1771aab`,
`0x1771b15`) are alignment NOPs after unconditional jumps.

- **Probe.** With the availability cache at UNINIT, the first call issues
  `syscall(318, 1, 0, 0)` with `al = 0`. A result of 0 or more stores 1. On
  -1, errno 38 or 1 stores 0. Any other errno, including 0 and negative
  values, stores 1 (rows for errno 4, 11, 13, 22, 0 and -1). The probe is a
  single call: errno 4 is not retried (`p-eintr`). Only cached 0 selects the
  device path; any other non-UNINIT value, for example 2, selects getrandom,
  even with a cached descriptor (`g-fd-cached`, `p-ok-fd-cached`).
- **Fill loops.** Both loops call `syscall(318, dest, len, 0)` or
  `read(fd, dest, len)` until `len` reaches 0. Each positive return advances
  `dest` and reduces `len`. A return larger than `len` yields `0x80000002`.
  So do 0 and any negative value other than -1. On -1 the loop reads errno.
  Errno 4 retries. Errno 0 or below yields `0x80000001`. Any other errno is
  returned unchanged: for example 11, 14 and 38 from getrandom (38 is not
  retried once availability is cached), and 11 and 5 from read.
- **64-bit results.** The loops' `test rax,rax; jle`, `sub rbx,rax; jb`
  and `cmp rax,-1`, and the probe's `test rax,rax; jns`, all use the whole
  register. A return of `2^32 + 32` for a 32-byte request writes 32 bytes
  and still yields `0x80000002` (`g-above-u32`, `f-above-u32`). A return of
  `-2^32 - 1` yields `0x80000002` without reading errno (`g-below-i32`,
  `f-below-i32`). A probe result of `2^31` caches 1 without reading errno
  (`p-above-i32`), and `-2^32` with errno 38 caches 0 and takes the device
  path (`p-below-i32-enosys`). These six rows were added after review
  finding 1 of the Rust packet, and the eight rows for probe errnos 4, 11,
  13 and -1, a cached descriptor beside a nonzero availability word and
  open errno 11 after review finding 3. The original 47 rows are unchanged.
- **Descriptor initialization.** A cached descriptor other than UNINIT is used
  without the mutex. Only its low 32 bits reach `read`: cache `0x100000007`
  reads fd 7. Otherwise the provider locks `0x64ffec8` and checks the cache
  again. Another thread's value found there is used after unlock. Initialization
  opens `/dev/random` with flags `0x80000`, retrying errno 4 only (errno 11
  is returned from either open: `i-random-eagain`, `i-urandom-eagain`). It polls
  `{fd, events=1, revents=0}` with `nfds=1, timeout=-1`, retrying errno 4 and
  11. Any result of 0 or more is accepted. It closes that descriptor, then
  opens `/dev/urandom` with the same flags and retries. The zero-extended
  descriptor is stored before unlock. Each failure returns its errno, or
  `0x80000001` for errno 0 or below. A poll failure closes the first
  descriptor. The cache stays UNINIT, and every path that locks also unlocks.
  Only EAX of the int-returning hooks is consumed: the upper bits the hooks
  return (`0x5a5a5a5a`) never reach a status or the cache.
- **Zero length.** No fill call is made, but the probe and descriptor
  initialization still run (`p-len0-enosys` publishes fd 4 and returns 0).

**Fill contract for the reseed request.** The helper passes a zeroed 32-byte
stack buffer and length 32, and tests only EAX. Status 0 occurs only after
the returns sum exactly to 32. They fill the buffer in order, with no write
past it (an 8-byte guard is checked in every row). Every nonzero status is
one of: an errno above 0 other than 4 (11 also excluded during the poll),
`0x80000001` or `0x80000002`. A nonzero status can follow partial or full
writes. `g-overcount` writes all 32 bytes and still returns `0x80000002`.
The buffer is therefore usable only on status 0, which is what the helper
does. This supplies the provider side of `EntropyOutcome` in
`src/node115-rng-buffer-selection`: `Seed` is the 32 provider bytes after
status 0, and `Unavailable` is any of the nonzero statuses above.

This confirms each behavioural claim of the static
[RE-012-entropy-device-fallback-115](../RE-012-entropy-device-fallback-115/README.md)
packet on interpreted rows. It adds the probe's errno-0 and nonzero-cache
cases, the status values, the fill-pointer advance, the 32-bit descriptor
truncation and the zero-length initialization. The RE-002 census attributes
this body to getrandom 0.2.15 through 0.4.3, which share identical bodies.
The behaviour matches the public getrandom Linux fallback, but that match is
an inference and is not used as evidence here.

## Controls

`verify.py` reruns all 61 cases on single-byte patches of the target body:

| Patch | Byte | Rows changed |
| --- | --- | ---: |
| UNINIT sentinel compare `-1 -> -2` at `0x177190e` | `ff->fe` | 15 |
| getrandom EINTR compare `4 -> 5` at `0x1771986` | `04->05` | 2 |
| read EINTR compare `4 -> 5` at `0x1771a82` | `04->05` | 2 |
| probe ENOSYS compare `38 -> 39` at `0x17719bd` | `26->27` | 3 |
| probe EPERM compare `1 -> 2` at `0x17719c3` | `01->02` | 1 |
| unexpected status `0x80000002 -> 0x80000003` at `0x1771a8b` | `02->03` | 10 |
| getrandom errno floor `0x80000001 -> 0x80000009` at `0x1771932` | `01->09` | 2 |
| poll EAGAIN compare `11 -> 12` at `0x1771bac` | `0b->0c` | 2 |
| `/dev/random` open flags `0x80000 -> 0x90000` at `0x1771abf` | `08->09` | 17 |
| poll events `1 -> 2` at `0x1771ae5` | `01->02` | 14 |
| `int3` over the padding NOP at `0x1771938` | `0f->cc` | 0 (expected) |

## Results and limitations

The provider's status codes and its fill contract for the 32-byte reseed
request are established on interpreted target bytes. No byte window, gate or
Rust code changes. The import bodies are hooks. Kernel and libc behaviour,
real interleavings beyond one scripted race, and entropy quality remain
unestablished. Errno values are scripted inputs, not observed kernel results.

Next question: compose this contract with the policy crate. Add a provider
adapter that maps status 0 plus the 32 written bytes to `EntropyOutcome::Seed`
and any nonzero status to `Unavailable`. Then replay `vectors.tsv` through a
scripted-OS Rust model of this body, so the reseed path no longer takes
`EntropyOutcome` as a supplied premise.
