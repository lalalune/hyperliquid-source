# RE-001 #3929 · Which book-user map survives conversion?

Orderbook, static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8e1b0f2e4e. This follows the observed but unmatched conversion in
[the row reader](../RE-001-node115-foundation-book-user-rows/README.md)
and the [reverse direction](../RE-001-node115-residual-book-user/README.md).

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, use a new work path.

```sh
p=research/work-items/RE-001-node115-residual-book-return
bash "$p/build.sh" work/return12
python3 "$p/check.py" work/return12
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass `--register` to the verifier to replay the orderbook shard, followed
by `make catalogue`. The independent Rust probe reuses the MIT hybrid
collection and jemalloc ABI from the two linked packets' build inputs.
No Cargo graph, target execution or probe execution. The script records
all flags, including ThinLTO, opt-level 3, 16 CGUs, overflow checks and
an LLVM inline threshold of 160. Keeping drop function pointers and this
threshold are probe choices. Neither establishes the original flags.

## Evidence

All addresses are ELF VAs. Both S3 entries have empty attribution and
complete .eh_frame ranges. The input map visitors load User at 0x45a0ec
and call 0x2f660a0. Each calls a value reader and then its converter.
A second wrapper reserves 120 stack bytes and calls the same pair.
comparison.json contains all eight checked incoming calls, full body
hashes, source symbols, raw mismatches, FDEs, LSDAs and relocations.

| Converter | Visitor call | Value reader | Wrapper call | Drop | Collect |
| --- | --- | --- | --- | --- | --- |
| [0x3877250,0x387738d) | 0x372a250 | 0x31a8300 | 0x38d03e4 | 0x38ef2b0 | 0x3bcc180 |
| [0x3877390,0x38774cd) | 0x3734770 | 0x3157750 | 0x38d0584 | 0x38ef150 | 0x3bcc2e0 |

At +0x30 each compares the input word from +0x40 to 0x8000000000000001.
Inequality moves those 32 bytes and drops the object at +0x20. Equality
selects an owning iterator over +0x20, distinguishing 0x8000000000000000
from a ring capacity. A 72-byte iterator feeds the collector. Both paths
store the resulting map at output +0x20, retain the first 32 bytes, and
move 24 bytes from input +0x60 to output +0x40. Cleanup frees the ring
backing with an eight-byte stride and drops the set through 0x392f8e0.

## Inference and controls

This fits a 120-byte brUu representation with an optional current map.
A present map wins. Otherwise the model converts each old trigger into
an untriggered-order variant to populate the 88-byte state. The collector
body is still unmatched, so the variant and payload types remain inferred.
The perp and spot probes use different word stand-ins. We pair perp with
0x3877390 following the row reader's PerpDex path. Neither the integer
signedness nor the market can be inferred from these converters alone.

Taking b and r first and consuming the trigger field directly inside
unwrap_or_else yields the target cleanup and move order. An explicit
match dropping the legacy field in the present arm gave 327 bytes.
Adding a local binding for the map inside the closure gave 317 bytes but
58 different unmasked bytes in the perp probe against 0x3877250.

Two builds per model agree. Each complete STT_FUNC matches 296/317 bytes
raw and 293/293 outside four PLT32 and two GOTPCREL four-byte operands
(addend −4). Zero raw bodies, two qualified windows. No padding or helper
credit. The two bodies differ in binding only for drop and collect.
The checker rejects truncation, the other body's bindings and a bit flip
at every byte. CFI agrees outside the CIE, initial location and LSDA
displacements. Both full 28-byte exception tables agree.

Source/target sizes are 200/349 for the old map drop, 339/346 for the
collector and 637/730 for set cleanup. The two observed collectors and
drop paths, remaining data and unwind placement, and whole-ELF identity
are open. No gate change. Next resolve the collector's sort and dedup
calls before claiming the entry mapping.
