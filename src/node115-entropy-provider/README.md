# Node #115 entropy provider over a scripted OS

Independently authored MIT `no_std` Rust with `forbid(unsafe_code)`. It
reconstructs the entropy provider `0x17718f0..0x1771bdc` (748-byte FDE) of
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reseed helper `0x5bb9850` calls it through slot `0x64e22f8` at
`0x5bb987c`. Addresses are ELF virtual addresses.

`fill(&mut Caches, &mut impl Os, &mut [u8]) -> u32` returns the provider
status. `Caches` holds the two `.data` words `0x64f06b0` (getrandom
availability) and `0x64f06b8` (cached `/dev/urandom` descriptor), both
`u64::MAX` at load. `Os` stands for the eight import slots: the getrandom
`syscall` (the availability probe passes an empty slice), `__errno_location`,
the mutex at `0x64ffec8`, `open`, `poll`, `close` and `read`. Its default
`stored` method observes each cache store. The crate never calls the kernel,
opens a device or produces entropy.

Behaviour, with each branch cited to its instruction in `src/lib.rs`:

- The UNINIT availability word triggers a probe. A result of 0 or more caches
  1. Errno 38 or 1 caches 0. Any other errno, including 0 and negative values,
  caches 1. Only a cached 0 selects the device path.
- Both fill loops advance by each positive return and retry only errno 4.
  They return any other positive errno, `0x80000001` for errno 0 or below, and
  `0x80000002` for a zero return, a negative return other than -1, or a
  return above the remaining length.
- An UNINIT descriptor word is initialized under the mutex and checked again
  after locking. `/dev/random` is opened with flags `0x80000`, retrying errno
  4. It is polled with `{fd, 1, 0}`, `nfds` 1 and timeout -1, retrying errno
  4 and 11, and then closed. `/dev/urandom` is opened the same way. Its
  zero-extended descriptor is stored before the unlock, and only its low 32
  bits reach `read`. Every path that locks also unlocks.
- An empty request makes no fill call but still probes and initializes.

`tests/target_vectors.rs` replays all 47 rows of
`research/work-items/RE-001-node115-entropy-provider-emulation/vectors.tsv`.
Those rows come from interpreting the target bytes with hooked imports. The
test compares status, both caches, the buffer and the whole call and store
trace. It also checks that a corrupted target field is detected and that
five errno-policy deviations (for example, retrying errno 5) fail exactly
their rows.
`research/work-items/RE-001-node115-entropy-provider-rust/verify.py`
re-derives the rows from the ELF, runs these tests and checks eleven compiled
source mutants.

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/node115-entropy-provider/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-entropy-provider/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-entropy-provider/Cargo.toml -- -D warnings
python3 -B research/work-items/RE-001-node115-entropy-provider-rust/verify.py
```

Limits: the comparison is behavioural on interpreted rows. It is not a
compiled-byte match, and no byte window is registered. Kernel, libc and device
behaviour, real thread interleavings (only one scripted race), the persistence
of `revents` across poll retries, and entropy quality are outside this model.
