# RE-001: replay the #115 entropy provider rows through an independent Rust model and compose it with the reseed helper

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `38ea2d5bebba9dffb179aef42ad7de3485052142`
  (provider model); adapter and composition on `a8f757224`
- Claim status: observation. The compiled Rust model reproduces all 61
  interpreted provider rows. The adapter maps them to `EntropyOutcome`. 82 of
  the 94 reseed entropy requests reproduce their target state with the outcome
  derived through the provider, and every compiled mutant fails its rows. This
  is behavioural agreement on scripted imports, not a byte match.
- Scope included and excluded: the provider FDE `0x17718f0..0x1771bdc`
  (748 bytes), as interpreted by
  [RE-001-node115-entropy-provider-emulation](../RE-001-node115-entropy-provider-emulation/README.md);
  the reseed helper's provider call `0x5bb9868..0x5bb98f5`; and the 127
  reseed rows of
  [RE-001-node115-rng-reseed-emulation](../RE-001-node115-rng-reseed-emulation/README.md).
  The crate is `src/node115-entropy-provider`. Excluded: libc, kernel and
  device behaviour behind the eight import slots; real thread interleavings
  beyond the one scripted race; `revents` persistence across poll retries;
  entropy quality; error-box allocation failure; the native ABI; and any
  compiled-byte comparison.

## Reproduce

From the repository root, on Linux x86_64, with the hydrated pinned artifact,
Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0
(`rustc 1.95.0 (59807616e 2026-04-14)`):

```sh
python3 -B research/work-items/RE-001-node115-entropy-provider-rust/verify.py
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-entropy-provider/Cargo.toml -- -D warnings
```

`verify.py` first runs the `verify.py` of both emulation packets. They
authenticate the ELF digest and re-derive `vectors.tsv` and the policy
crate's `target_emulation.tsv` from the target bytes. It then runs the crate
tests in debug and release and builds nineteen source mutants in
`work/entropy-provider-mutant/`. Each mutant runs the three replay tests on
one test thread, and every `MISMATCH` row is collected wherever it starts on
its line.
Everything is compared with [verification.json](verification.json);
`--write` regenerates that file after review. A run takes about half a
minute. The captured node is never executed, and no device, syscall or OS
entropy is used.

## Evidence

Provider facts come from the emulation packet. It interprets the complete
FDE, executing 196 of 202 instructions; the other six are alignment NOPs.
Its eight `R_X86_64_GLOB_DAT` slots are hooks that return scripted results.
Its `vectors.tsv` (SHA-256 `8b727d4b…5dff0e2`) has 61 rows, each with the
request length, both cache words before and after, the JSON import script,
the status, the buffer and the event trace. The trace records the call
arguments, errno reads, mutex calls and every store to the cache words
`0x64f06b0` and `0x64f06b8`.

Each model branch cites its instruction in `src/lib.rs`. They were read from
the `llvm-objdump` listing of the FDE:

- `0x177190b` (UNINIT probes); `0x1771911` and `0x17719d4` (only 0
  selects the device path).
- The probe `0x177198e..0x17719cd`: `jns` on the result, `jle` on errno, then
  `setne` against 38 and against 1.
- The loops `0x1771940..0x1771989` and `0x1771a40..0x1771a85`: `test rax;
  jle`, `sub rbx,rax; jb`, `cmp rax,-1`, `cmovle` with `0x80000001`, and
  `cmp eax,4`.
- Initialization `0x17719f4..0x1771bda`: lock, re-read at `0x1771a01`, two
  open loops with flags `0x80000`, the poll record built at
  `0x1771ad9..0x1771af3`, the poll retry on 11 and 4 at
  `0x1771baa..0x1771bb2`, close, the zero-extended store at `0x1771b4e`
  before the unlock at `0x1771b5c`, and the `mov edi,r15d` read argument
  at `0x1771a49`.

**Status range (observation from the listing).** Every path reaches the
epilogue `0x1771b6d` from one of five sites:

- `0x1771b6b xor eax,eax` returns 0.
- `0x1771989` and `0x1771a85` return the errno after `test eax,eax; cmovle`
  with `0x80000001`; errno 4 was retried.
- `0x1771a8f` returns the immediate `0x80000002`.
- `0x1771bda` returns the open or poll status. That status is an errno above
  0 that is not 4 (not 11 for poll), or `0x80000001` (`0x1771ad2`,
  `0x1771b42`, `0x1771bb6`).

The provider status is therefore 0, an errno in `1..=0x7fffffff` other than
4, `0x80000001` or `0x80000002`. A sampled sweep of the model also returns
only such statuses: errno -64..64 and the i32 extremes on all six failing
import positions, plus fill returns -3..40.

**Reseed call site (observation, `llvm-objdump` of `0x5bb9850..0x5bb99ad`).**
`0x5bb9868 xorps`, then `0x5bb986b`/`0x5bb9870 movaps` zero 32 bytes at
`rsp`. `0x5bb9874 mov rdi,rsp` and `0x5bb9877 mov esi,0x20` pass them. The
call through `0x64e22f8` is at `0x5bb987c`, and `0x5bb9882 test eax,eax; je
0x5bb98e7` is the only use of the status. On success, `0x5bb98e7..0x5bb98f5`
copy the 32 bytes into the seed. Otherwise `0x5bb9886` keeps the status.
`0x5bb988d` allocates 4 bytes through `0x64df480`, `0x5bb989c` stores the
status there, and `0x5bb98a8` frees the box through `0x64df4a0`. A null box
goes to `0x5bb9933`.

## Implementation and comparison

`src/node115-entropy-provider` is new MIT `no_std` Rust with
`forbid(unsafe_code)`. It provides
`fill(&mut Caches, &mut impl Os, &mut [u8]) -> u32`, where
`Caches { has_getrandom, fd }` starts at `u64::MAX`. `Os` has
`getrandom(&mut [u8]) -> isize` (the probe passes an empty slice),
`errno() -> i32`, `lock(&mut u64)`, `unlock()`,
`open(&CStr, i32) -> i32`, `poll(i32, i16, i32) -> i32`, `close(i32)` and
`read(i32, &mut [u8]) -> isize`. `lock` receives the descriptor cache, so a
scripted race can publish a descriptor. A defaulted `stored(Cache, u64)`
method observes the two cache stores.

`entropy_outcome(&mut Caches, &mut impl Os) -> EntropyOutcome` fills a zeroed
32-byte buffer. It returns `EntropyOutcome::Seed(buffer)` on status 0 and
`EntropyOutcome::Unavailable` otherwise. It lives in this crate and uses
`node115-rng-buffer-selection` as a path dependency; that crate is unchanged.

`tests/target_vectors.rs` replays all 61 rows with a scripted `Os` that
mirrors the emulator's hooks. It covers result order, `[result, errno]`
entries setting the errno cell (initially `0x5eed`), and the counter fill
pattern `0x5a + 7n` over `min(result, len)` bytes. It reproduces the same
event text, including the probe's pointer `0x1`. The race descriptor is read
from the row's `other-thread:FD=` event. Status, both caches, the buffer and
the whole trace must match exactly. An unscripted call, a leftover script
entry or a write past the request also fails a row. The same harness drives
`entropy_outcome` over the 57 rows of length 32. Status 0 must yield the
row's buffer as the seed, every other status must yield `Unavailable`, and
the caches and trace must still match.

The `getrandom` and `read` results are full-width `isize` values. Six rows
script results outside the `i32` range (`2^32 + 32`, `-2^32 - 1`, `2^31`
and `-2^32`): `g-above-u32`, `g-below-i32`, `f-above-u32`, `f-below-i32`,
`p-above-i32` and `p-below-i32-enosys`. They were added after review
finding 1, which showed that a model truncating either result to `i32`
passed every earlier row. The `fill-result-i32` and `probe-result-i32`
mutants now fail them.

Review finding 3 showed three more branch mutants that passed every row:
the probe caching 0 on errno 11, a cached descriptor overriding a nonzero
availability word, and the open loops retrying errno 11 (caught only by a
self-derived test). Eight target rows now cover them: `p-eintr`,
`p-eagain`, `p-eacces` and `p-errno-minus1` (probe errnos 4, 11, 13 and -1
all cache 1, with no retry), `g-fd-cached` and `p-ok-fd-cached` (getrandom
with descriptor 7 cached), and `i-random-eagain` and `i-urandom-eagain`
(either open returns errno 11). The mutants
`probe-eagain-unavailable`, `probe-retries-eintr`,
`cached-fd-overrides-getrandom` and `open-retries-eagain` fail them.

`tests/reseed_composition.rs` replays the policy crate's 127 reseed rows. For
each entropy request, the supplied premise is replaced by `entropy_outcome`
over scripted imports that return the emulation's fixture seed or failure
errno. An `ok` premise rotates through four import paths: cached getrandom,
probe then split getrandom, a cached descriptor with EINTR, and a full
device initialization. A `fail:N` or `allocfail:N` premise rotates through
three: getrandom, read and the `/dev/random` open. The composed `begin`,
`resume` and `complete` state must equal every target column. The 12
`fail:2147483648` rows supply a status outside the provider's range, so no
import script reaches them, and they keep their premise.

Results (`verification.json`):

- 61/61 provider rows, 57/57 adapter rows and 115/115 composed reseed rows
  match (82 entropy requests plus 33 word and refill rows), in debug and
  release.
- 8/8 tests pass; Clippy with `-D warnings` and rustfmt are clean.

Negative controls:

| Control | Kind | Rows that must fail (exactly) |
| --- | --- | --- |
| status, has, fd, buffer or trace corrupted in `i-ok` | in-test comparator | `i-ok`, on that field only |
| errno 5 read as 4 (retry errno 5) | in-test errno remap | `i-read-eio` |
| errno 11 read as 4 | in-test errno remap | `f-eagain`, `g-eagain`, `i-random-eagain`, `i-urandom-eagain` |
| errno 4 read as 5 (never retry) | in-test errno remap | `f-eintr`, `g-eintr`, `g-eintr-split`, `i-open-eintr`, `i-poll-eintr` |
| errno 1 read as 22 | in-test errno remap | `p-eperm` |
| errno 0 read as 38 | in-test errno remap | the six `*-errno0` rows |
| imports deliver 31 seed bytes, then return 0 | in-test composition | the 68 `ok` entropy rows |
| seed delivered from its second byte | in-test composition | the 68 `ok` entropy rows |
| failure premises scripted as success | in-test composition | the 12 `fail:1` and 2 `allocfail:9` rows |
| `retry-errno-5` | compiled mutant | `i-read-eio`, `adapter/i-read-eio` |
| `probe-eperm-available` | compiled mutant | `p-eperm`, `adapter/p-eperm` |
| `probe-nonpositive-unavailable` | compiled mutant | `p-errno0`, `p-errno-minus1`, and their adapter rows |
| `errno-0-not-floored` | compiled mutant | `f-errno0`, `g-errno0`, `i-random-errno0`, `i-urandom-errno0`, and their adapter rows |
| `overcount-clamped` | compiled mutant | `f-overcount`, `g-overcount`, `g-split-overcount`, `f-above-u32`, `g-above-u32`, and their adapter rows |
| `has-cache-only-1` | compiled mutant | `g-cache-2`, `adapter/g-cache-2` |
| `zero-length-early-return` | compiled mutant | `p-len0`, `p-len0-enosys` |
| `no-recheck-under-lock` | compiled mutant | `i-race`, `adapter/i-race` |
| `fd-cache-full-width` | compiled mutant | `f-fd-upper-bits`, `adapter/f-fd-upper-bits` |
| `poll-eagain-not-retried` | compiled mutant | `i-poll-eagain`, `adapter/i-poll-eagain` |
| `poll-failure-keeps-fd` | compiled mutant | `i-poll-enomem`, `i-poll-errno0`, and their adapter rows |
| `fill-result-i32` | compiled mutant | `f-above-u32`, `f-below-i32`, `g-above-u32`, `g-below-i32`, and their adapter rows |
| `probe-result-i32` | compiled mutant | `p-above-i32`, `p-below-i32-enosys`, and their adapter rows |
| `probe-eagain-unavailable` | compiled mutant | `p-eagain`, `adapter/p-eagain` |
| `probe-retries-eintr` | compiled mutant | `p-eintr`, `adapter/p-eintr` |
| `cached-fd-overrides-getrandom` | compiled mutant | `g-fd-cached`, `p-ok-fd-cached`, and their adapter rows |
| `open-retries-eagain` | compiled mutant | `i-random-eagain`, `i-urandom-eagain`, and their adapter rows |
| `adapter-nonzero-status-seed` | compiled mutant | the 26 nonzero adapter rows and the 14 reachable failure premises |
| `adapter-seed-discarded` | compiled mutant | the 31 status-0 adapter rows and the 68 `ok` premises |

The errno remap stands in for a model that treats one errno like another. The
model uses errno only in comparisons with 1, 4, 11, 38 and `<= 0`, and as a
returned status, so the remapped run follows that model's path. The compiled
mutants edit `src/lib.rs` in a scratch copy. Each must fail exactly the rows
recorded in `verification.json`.

## Results and limitations

The reseed path no longer needs a premise about the provider's output. For 82
of the 94 entropy requests, the policy state comes from the provider model
over scripted imports and matches the target rows. The provider's status
range shows that the remaining 12 rows' supplied status `0x80000000` cannot
come from `0x17718f0`. Those rows exercise only the helper's nonzero test,
which every reachable failure status shares.

This covers only behaviour under scripted imports. No byte window is
registered, because no compiled-byte comparison was made. Kernel, libc and
device behaviour, real concurrency, the poll `revents` round trip, error-box
allocation failure and entropy quality are not established. Errno values are
scripted inputs. No progress gate changes.

Next question: interpret the TLS prologue `0x1501360..0x150139d` ahead of the
draw window. Which thread-local slot holds the RNG handle, how is it
initialized lazily, and what state does the window receive? Then extend the
reseed replay to start at `0x1501360`.
