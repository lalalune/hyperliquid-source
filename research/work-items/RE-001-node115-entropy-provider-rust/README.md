# RE-001: replay the #115 entropy provider rows through an independent Rust model

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `38ea2d5bebba9dffb179aef42ad7de3485052142`
- Claim status: observation (the compiled Rust model reproduces all 47
  interpreted target rows, and every compiled mutant fails its rows).
  It is behavioural agreement on scripted imports, not a byte match.
- Scope included and excluded: the provider FDE `0x17718f0..0x1771bdc`
  (748 bytes), as interpreted by
  [RE-001-node115-entropy-provider-emulation](../RE-001-node115-entropy-provider-emulation/README.md).
  The new crate is `src/node115-entropy-provider`. Excluded: libc, kernel and
  device behaviour behind the eight import slots, real thread interleavings
  beyond the one scripted race, `revents` persistence across poll retries,
  entropy quality, the native ABI and compiled-byte comparison.

## Reproduce

From the repository root, on Linux x86_64, with the hydrated pinned artifact,
Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0
(`rustc 1.95.0 (59807616e 2026-04-14)`):

```sh
python3 -B research/work-items/RE-001-node115-entropy-provider-rust/verify.py
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-entropy-provider/Cargo.toml -- -D warnings
```

`verify.py` runs the emulation packet's `verify.py`, which authenticates the
ELF digest and re-derives `vectors.tsv` from the target bytes. It then runs
the crate tests in debug and release, builds eleven source mutants in
`work/entropy-provider-mutant/`, and compares everything with
[verification.json](verification.json); `--write` regenerates that file
after review. It takes about 20 seconds. The captured node is never executed,
and no device, syscall or OS entropy is used.

## Evidence

The target facts come from the emulation packet. It interprets the complete
FDE, executing 196 of 202 instructions; the other six are alignment NOPs.
Its eight `R_X86_64_GLOB_DAT` slots are hooks that return scripted results.
Its `vectors.tsv` (SHA-256 `71def4b4…061b4f`) has 47 rows, each with the
request length, both cache words before and after, the JSON import script,
the status, the 32-byte buffer and the event trace. The trace records the
call arguments, errno reads, mutex calls and every store to the cache words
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

## Implementation and comparison

`src/node115-entropy-provider` is new MIT `no_std` Rust with
`forbid(unsafe_code)` and no dependencies. It provides
`fill(&mut Caches, &mut impl Os, &mut [u8]) -> u32`, where
`Caches { has_getrandom, fd }` starts at `u64::MAX`. `Os` has
`getrandom(&mut [u8]) -> isize` (the probe passes an empty slice),
`errno() -> i32`, `lock(&mut u64)`, `unlock()`,
`open(&CStr, i32) -> i32`, `poll(i32, i16, i32) -> i32`, `close(i32)` and
`read(i32, &mut [u8]) -> isize`. `lock` receives the descriptor cache, so a
scripted race can publish a descriptor. A defaulted `stored(Cache, u64)`
method observes the two cache stores.

`tests/target_vectors.rs` replays all 47 rows with a scripted `Os` that
mirrors the emulator's hooks. It covers result order, `[result, errno]`
entries setting the errno cell (initially `0x5eed`), and the counter fill
pattern `0x5a + 7n` over `min(result, len)` bytes. It reproduces the same
event text, including the probe's pointer `0x1`. The race descriptor is read
from the row's `other-thread:FD=` event. Status, both caches, the buffer and
the whole trace must match exactly. An unscripted call, a leftover script
entry or a write past the request also fails a row.

Results (`verification.json`): 47/47 rows match in debug and release. The
three tests pass, and Clippy with `-D warnings` and rustfmt are clean.

Negative controls:

| Control | Kind | Rows that must fail (exactly) |
| --- | --- | --- |
| status, has, fd, buffer or trace corrupted in `i-ok` | in-test comparator | `i-ok`, on that field only |
| errno 5 read as 4 (retry errno 5) | in-test errno remap | `i-read-eio` |
| errno 11 read as 4 | in-test errno remap | `f-eagain`, `g-eagain` |
| errno 4 read as 5 (never retry) | in-test errno remap | `f-eintr`, `g-eintr`, `g-eintr-split`, `i-open-eintr`, `i-poll-eintr` |
| errno 1 read as 22 | in-test errno remap | `p-eperm` |
| errno 0 read as 38 | in-test errno remap | the six `*-errno0` rows |
| `retry-errno-5` | compiled mutant | `i-read-eio` |
| `probe-eperm-available` | compiled mutant | `p-eperm` |
| `probe-nonpositive-unavailable` | compiled mutant | `p-errno0` |
| `errno-0-not-floored` | compiled mutant | `f-errno0`, `g-errno0`, `i-random-errno0`, `i-urandom-errno0` |
| `overcount-clamped` | compiled mutant | `f-overcount`, `g-overcount`, `g-split-overcount` |
| `has-cache-only-1` | compiled mutant | `g-cache-2` |
| `zero-length-early-return` | compiled mutant | `p-len0`, `p-len0-enosys` |
| `no-recheck-under-lock` | compiled mutant | `i-race` |
| `fd-cache-full-width` | compiled mutant | `f-fd-upper-bits` |
| `poll-eagain-not-retried` | compiled mutant | `i-poll-eagain` |
| `poll-failure-keeps-fd` | compiled mutant | `i-poll-enomem`, `i-poll-errno0` |

The errno remap stands in for a model that treats one errno like another. The
model uses errno only in comparisons with 1, 4, 11, 38 and `<= 0`, and as a
returned status, so the remapped run follows that model's path. The compiled
mutants edit `src/lib.rs` in a scratch copy, and each must fail exactly the
rows listed.

## Results and limitations

The provider semantics established on interpreted target rows are now an
independently compiled Rust model. It agrees with all 47 rows, and 16
behavioural controls show that the rows tell these deviations apart. This
covers only behaviour under scripted imports. No byte window is registered,
because no compiled-byte comparison was made. The results do not cover
kernel, libc or device behaviour, real concurrency, the poll `revents`
round trip, or entropy quality. Errno values are scripted inputs. No progress
gate changes.

Next question: map status 0 plus the 32-byte buffer to
`EntropyOutcome::Seed`, and any nonzero status to `Unavailable`. This
adapter belongs in this crate, and it should be checked against these rows
and the policy crate's reseed path.
