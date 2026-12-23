# RE-009 #3910 · Final checkpoint batch folds

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 08da7a1a5a. Can a generic batch fold reproduce both incoming
copies observed in the [row comparison](../RE-009-i3910-checkpoint-rows/README.md)?

## Evidence

ELF virtual addresses with exclusive ends. The [prefix scans](../RE-009-i3910-checkpoint-scans/README.md)
call once at the full batch threshold and once for a nonempty tail.
Each fold calls a different [Rayon dispatcher](../RE-009-i3910-checkpoint-rayon/README.md)
at +0x96. The three distinct target hashes and caller edges disambiguate
one unplaced compiler body. These are the only three matching 639-byte
extents among the indexed FDEs under the shared operand mask.

| Table | Full and tail calls | Fold range | FDE | ParallelExtend | LSDA |
|---|---|---|---|---|---|
| Es | 0x3d4a9dd, 0x3d4ab1f | 0x3d4c090..0x3d4c30f | 0x125b5e8 | 0x3d9da90 | 0x3051d8 |
| Ea | 0x3d4b0fd, 0x3d4b23f | 0x3d4be10..0x3d4c08f | 0x125b58c | 0x3d9c4c0 | 0x3051c8 |
| Ec | 0x3d4b72c, 0x3d4b8e7 | 0x3d4bb90..0x3d4be0f | 0x125b530 | 0x3d9d480 | 0x3051b8 |

Each body shrinks the input threshold by shifting right ten bits. Its
partial summaries are 0x810 bytes. The 0x2868-byte frame holds the
running summary at +0x2058. The loop copies each new item to +0x1848,
the running value to +0x18 and the same new item to +0x828. Over
[+0x144,+0x1eb) two u64 sums saturate using the second copy's counters
and 1024 big-endian u16 lanes wrap using the first copy. Then it copies
+0x18 back to +0x2058. Empty input to the serial loop returns the initial
value. The vector is freed only for nonzero capacity. The protected range
[+0x89,+0x9b) covers the dispatcher call. Cleanup at +0x250 frees the
vector if allocated and resumes unwinding. See [census.json](census.json)
for branch targets, copy operands, calls, CIE, CFI and exception bytes.

## Implementation and comparison

[batch.rs](batch.rs) adapts the MIT row probe. The accumulator and both
operations are generic. Computing the minimum before creating the local
vector, passing the iterator directly to par_extend, then moving the vector
out of its scope allows the compiler to reuse space. Moving the incoming
summary after reading its counters keeps both copies. The paired build
changes that move to a borrow and produces 588 bytes with three register
calls in the loop instead of four, versus the previous 569-byte row
probe. This identifies a sufficient compiler input. Original types,
source spelling and build profile remain inferred.

[census.py](census.py) checks complete STT_FUNC and target FDE ranges.
Only seven compiler RELA fields per body are excluded, four bytes each
with addend -4. PLT32 binds the dispatcher and _Unwind_Resume at
0x63f0a50. GOTPCREL binds memcpy via 0x64df508 (including the r15 load)
and sdallocx via 0x64df4a0 to 0x635de30. Placement evaluates S+A-P
against those endpoints, including the prior registered dispatcher hashes.
CFI agrees exactly and the CIE personality resolves to 0x5cad7b0. Each
16-byte LSDA agrees. Shifted destinations, shifted entry and LSDA,
truncation and one low-bit flip per placed byte must fail.

Each placement gives 612/639 raw and 611/611 outside the seven fields.
Totals are 1836/1917 raw and 1833/1833 outside 21 fields. Zero raw-equal
windows. [bodies.bin](bodies.bin) stores the shared unmodified compiler
body once. No additional credit for helpers or alternate builds.

## Reproduce

From the repository root on Linux x86-64, Rust 1.95.0 (59807616e,
LLVM 22.1.2), GNU ar and nm 2.42, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. [build.sh](build.sh) pins the checkpoint-hash lockfile
for offline Rayon 1.10.0 and node115-abci, uses the ABCI drop probe's
allocator interface and compiles with overflow checks, opt-level 3,
ThinLTO and 16 CGUs. Only the independent tests execute.

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-folds
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" work/cf29$i >work/cf29$i.log 2>&1
    python3 -B "$p/census.py" work/cf29$i >work/replay29$i.log
    cmp "$p/offline.log" work/replay29$i.log
done
```

Both builds reproduced [offline.log](offline.log). Six tests per build
covered asymmetric encodings, zero, one, two and seven rows, exact maximum,
overflow and lane wrap. Vendored rayon-core emitted static mutable reference
warnings. Initial recording used --write. Registration used --register
followed by make catalogue.

## Limits

The recorded bindings are conditional on target layout. No vtable is
identified. The local dispatchers are 718 vs 769 bytes, in_worker is
227 vs 215 and the local bridge helpers differ. Earlier configurations
reproduce the dispatchers and bridges separately. The code handle models
a shared byte vector. This leaves native linkage, transitive helper and
data closure and the whole storage denominator open. No gate change.
Next isolate the extra stack probe in the row consumers at 0x43d7470,
0x43d79b0 and 0x43d7720, each still 16 bytes short.

Lock pin updated 2026-12-23: `build.sh` now pins `src/node115-db/checkpoint-hash/Cargo.lock` at SHA-256 `266993296cf556d10ac6f4516786e25c915538c3d0eab2bc2d6395c0d706cd28`. The old pin (`444bb4a9...`) failed after `68ab6f85a1` moved `cpufeatures` from 0.3.1 to 0.3.2 and added `libc`. With the new lock the rebuild still binds every window of this packet by code equality outside relocation fields (see the `--build-sh` rows in [unwind-sweep-storage offline.log](../RE-002-i11364-unwind-sweep-storage/offline.log)).
