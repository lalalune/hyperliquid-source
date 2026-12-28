# RE-001 #3906 and RE-002 #11364 · Reverse iteration over borrowed L1Map rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 754d256db1a. Only offline compilation, reconstructed Rust tests
and static parsing of the authenticated node. No captured code was executed.

## Implementation and observations

The [base crate](../../../src/node115-base/src/l1_map_iter.rs) now implements
`DoubleEndedIterator` on its existing borrowed `Iter`. The earlier
[executed-row probe](../RE-009-node115-abci-executed-rows/) implemented it
locally. This [probe](probe.rs) imports the integrated crate. A separate
module keeps the standalone l1_map.rs probes and their local implementations
usable without changing their inputs.

All four 74-byte functions start with a discriminator check. A value other
than 2 transfers control directly to the tree helper. The other branch
compares the end and beginning of the second deque span. When it is empty,
the code switches spans and tests for exhaustion. A successful step backs
up by 40 bytes and returns the row address and its value at +8. On exhaustion
the first result register is zero. The second register then has no value
semantics.

| Caller FDE | Direct calls | Iterator | Tree helper |
|---|---:|---|---|
| 0x2d25620 | 45 | 0x2666c80 | 0x239a3d0 |
| 0x2d25620 | 46 | 0x2666cd0 | 0x239a3d0 |
| 0x5a046f0 | 43 | 0x4e2a4e0 | 0x514dc20 |
| 0x5a03fa0 | 43 | 0x4e2a530 | 0x514dc20 |

[Replay](replay.py) decodes each complete caller, checks the 177
[instruction addresses](placements.json) and binds the four jumps to whole
compiler symbols. Each 693-byte tree helper uses two distinct location
descriptors pointing at alloc's btree/navigate.rs, 546:52 and 166:35.
Both panic calls in each helper use slot 0x64df830, which resolves to
0x1680c10. These comparisons stop at the panic destination.

## Scope and controls

The [records](records.json) retain the compiler bodies, relocation fields,
raw constants, FDE bounds and all six unwind comparison fields. Only
four-byte ELF operands are omitted for candidate selection. The final
comparison covers all 1,682 placed bytes including 12 operands. No padding
is ignored. The [ledger](results.tsv) adds four exact Foundation frames for
already registered functions. The two dependency frames already have
[verdicts](../RE-002-node115-unwind-comparison/results.tsv).

All three alternate layouts yield 74 bytes. Rows of 32 and 48 bytes
change the stride at +0x32. A 40-byte row with a 16-byte key moves the
value from +8 to +16 at +0x3d and +0x48. The key and value types remain
layout witnesses. A build with only the first two layouts and 16 codegen
units produced a 709-byte tree helper. Using three units gave 693 bytes
and four extra call frame padding bytes. Compiling all four layouts
together with three units reproduces the code and unwind records. The
original compilation partition, concrete application types and whole-node
identity remain open. No gate change.

## Reproduction

Run at the repository root. [Offline output](offline.log) records the
compiler, repeated builds, the [Rust tests](../../../src/node115-base/tests/l1_map_iter.rs)
for wraparound, promotion, exhaustion and mixed traversal, and corruption controls.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-next-back
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_next_back_115.py
CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-base/Cargo.toml --target-dir work/base-reverse-tests -j3
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
