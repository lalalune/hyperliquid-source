# RE-009 · #3923 · Exchange slot 2 in a named checkpoint

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The base `3ec973d625a1aced38545d4d46000651ed099323` can frame
`spot_books`. The [shared projection](../RE-009-node115-abci-typed-checkpoint/)
leaves this child opaque. [spot.rs](../../../src/node115-abci/src/state/named_checkpoint_typed/spot.rs)
decodes the emitted value into `Books(Vec<Book>)` and writes from those
owned fields. This packet asks whether #115's map reader and two named
writers agree on concrete book values and whether independent Rust can
preserve the resulting bytes.

## Reproduce

Run from the repository root on Linux x86-64. The test checkout includes
the shared typed projection, the new module and `pub mod spot;`. The base
lock failed locked resolution because it omitted the existing vendored
`shlex` 1.3.0 dependency of `node115-db`. Validation used the upstream
`src/node115-abci/Cargo.lock` at `e640d27065b6e198c0e5ab925b3a8ab660f7132f`
(SHA-256 `4eacd45b0eb53ed3060b59a29e630be049d960e2f9413aacaf9c2321df14d91c`).
This module changes no dependencies.

```sh
p=research/work-items/RE-009-node115-abci-spot-checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_TEST_THREADS=1
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/state/named_checkpoint_typed/spot.rs
cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --lib --locked --offline -j1 state::named_checkpoint_typed::spot::tests
cargo +1.95.0 test --release --manifest-path src/node115-abci/Cargo.toml --lib --locked --offline -j1 state::named_checkpoint_typed::spot::tests
```

[Offline output](offline.log) records compiler versions, input hashes,
selected original bytes, call targets, FDE hashes, target outcomes and both
test profiles. The final Clippy `--lib -- -D warnings` check reports ten
diagnostics outside this module. Vendored shlex also warns during build.
Only the explicit `--write` option regenerates fixtures and tables.

## Evidence from #115

Addresses are ELF virtual addresses. [verify.py](verify.py) authenticates the
target through `tools/x86_115.py`. The one-entry Exchange map visitor
`0x2fd7260` dispatches through table `0x655820`, index 2, to `0x2fd8620`.
Call `0x2fd864f` enters `0x2f72ba0` with the name `Books` at `0x7c61ad`.
On tag 9 the 24 bytes at frame +0xb40 copy to +0x220. The verifier compares
both locations and checks the live allocation and one call to `0x325b610`
per book from `0x38aa8e6`. The map run stops at `0x2fda834`, before the
outer required-field checks. The [state layout sketch](../RE-008-fam-a-order-decoders/)
and [prior compact records](../RE-009-i11359-compact-book-records/) provided
leads. The replay below independently tests the wire spellings.

Each writer receives the vector and its live reader allocations under the
shared harness's named options `00 04 00 01 00`. The compact writer
`0x5480950` uses +0x3ad8 at `0x5480df2`. The expanded writer `0x5481900`
uses +0x4648 at `0x5481da2`. Both call `0x52f2950`, which advances 288
bytes per row at `0x52f2a8c` and calls `0x5914e80`. The verifier checks the
preceding key and slices only the value from each frame. It reads that
output again, reruns both writers, and requires exact equality throughout.

| Named child | Book offset | Writer call and destination |
| --- | ---: | --- |
| `halfs` | 0xa8 | `0x5914f2f → 0x52fcd20` |
| `oid_to_key` | 0 | `0x5914f6c → 0x52d1f70` |
| `cloid_tracker` | 0x38 | `0x5914faa → 0x4d7d990` |
| `bod` | 0x80 | `0x5914ff7 → 0x52f3190` |
| `asset` | 0x110 | `0x5915038 → 0x57d00b0` |
| `user_states` | 0xe8 | `0x5915058 → 0x59d88a0` |
| `last_trade_px` | 0x108 | `0x5915074 → 0x59d8f50` |
| `total_sz` | 0x118 | `0x591508c → 0x59d95c0` |

Allocation, copies, comparison, selected error constructors and initialized
thread state use the shared interpreter models. The vector visitor loads
`memcpy` at `0x38aa88f` before calling through R12, so the verifier prebinds
the checked GOT relocation `0x64df508`. Two additional groups of FS accesses
in `0x46fe930` and `0x470c7d0` use the same 16-byte initialized state and
flag as the shared model. Only slot 2 is supplied to the named writers.
Unrelated child calls use the shared one-field harness's stand-ins. No
other frame bytes are counted.

## Results and interpretation

[replay.tsv](replay.tsv) contains both integration values, their original
reader inputs and wrong-type inputs. [additional.tsv](additional.tsv)
adds the remaining cases. All byte columns are hexadecimal.

| Case | Input bytes | Writer bytes | Observation |
| --- | ---: | ---: | --- |
| populated | 686 | 1,171 | Both halves, nested priority table and time queue, three dense indices and client ids, occupied and vacant entries, builder shares, mixed user orders |
| alternate | 188 | 521 | Two books, legacy trigger only, present zero fields, maximum u64 values |
| variants | 687 | 979 | Eleven description aliases including the suppressed limit and the payload-bearing TWAP slice, five time-in-force tags |
| signed | 202 | 310 | Twelve signed level keys including both i64 extrema and negative integer width changes |
| empty | 1 | 1 | Empty vector |
| legacy | 85 | 237 | Disagreement between `U` and `u` resolves to the `U` value |

Level keys sort as signed nonzero integers. Level priorities put larger
32-bit rates first and smaller order ids first on a tie. Client and order
indices preserve insertion order. User keys sort, the `b` set deduplicates,
and the `r` sequence keeps duplicates and order. Slab tags are `v` and `o`.
Within `U`, the fixed trigger uses `s` and the trailing record uses `t`.
The writer also emits `u` as the fixed-trigger subset without its wrapper.
Rust stores that subset once, checks both spellings at read time and
regenerates the redundant map on edits. Domain names beyond the confirmed
tags and aliases are interpretations of the data.

All six Rust values re-emit byte for byte. Both builds pass five tests.
[refused.tsv](refused.tsv) records 19 real reader errors, including zero
and overflowing level keys, duplicate map entries, reversed trigger tag,
wide priorities, and truncation. Rust tests also reject all 1,171 strict
prefixes of the populated output, nonminimal integers, invalid counts,
inconsistent redundant data and mutations that introduce duplicate keys.
The noncanonical input controls exercise the surrounding named contract,
which requires full consumption and equality after encoding. Generic
MessagePack spellings and exact target error text remain outside that
contract.

These are constructed values. They establish neither valid matching-engine
state nor replay of an authenticated checkpoint. Array lengths in this
one-entry probe stay below 16 books and the harness checks its input-buffer
bound. The full startup path, code-byte comparison, relocations, vtables
and helper closure remain open. No code bytes were normalized or registered.
No progress gate is requested. The next question is whether these same
reader allocations give the expected leaf streams at visitor `0x5967d80`.
