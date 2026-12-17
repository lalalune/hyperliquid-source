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

`entropy_outcome(&mut Caches, &mut impl Os) -> EntropyOutcome` is the reseed
helper's request, mapped to the policy crate `node115-rng-buffer-selection`
(a path dependency). `0x5bb9868..0x5bb9877` zero a 32-byte stack buffer and
pass length 32. The call through `0x64e22f8` is at `0x5bb987c`, and
`0x5bb9882 test eax,eax` is the only use of the status. Status 0 yields
`EntropyOutcome::Seed` with the filled buffer, which `0x5bb98e7` copies. Any
other status yields `Unavailable`: the helper stores it only in a 4-byte box
that it frees at `0x5bb98a8`.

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

`tests/target_vectors.rs` replays all 61 rows of
`research/work-items/RE-001-node115-entropy-provider-emulation/vectors.tsv`.
Those rows come from interpreting the target bytes with hooked imports. The
test compares status, both caches, the buffer and the whole call and store
trace. It also checks that a corrupted target field is detected and that
five errno-policy deviations (for example, retrying errno 5) fail exactly
their rows. The 57 32-byte rows also drive `entropy_outcome`. Status 0 must
yield the target buffer as the seed, and every other status must yield
`Unavailable`.

`tests/reseed_composition.rs` takes the policy crate's 127 reseed rows
(`../node115-rng-buffer-selection/tests/target_emulation.tsv`). It produces
each supplied entropy premise through `entropy_outcome` over scripted
imports. A seed comes from one of four import paths and a failure from one of
three. The composed state must equal the target columns. That covers 82 of the
94 entropy requests. The other 12 supply status `0x80000000`, which is outside
the provider's range, so they keep their premise. Truncated, shifted and
failure-ignoring imports each fail exactly the affected rows.

`research/work-items/RE-001-node115-entropy-provider-rust/verify.py`
re-derives both row sets from the ELF, runs these tests and checks nineteen
compiled source mutants.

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
So are failure to allocate the error box (`0x5bb9933`), the TLS access
before the draw window, and the native ABI of the adapter.
