# RE-001 · Issue #3906 · Replacement entry, lower-address candidate

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: foundation. Worker: foundation-a. Source baseline:
`e6b87194d850e790d01aad51d643b11f6ec23987`, plus this packet's independently
written `src/node115-base/src/entry_insert.rs` and Rust tests.
Static inspection and independent compilation only; neither captured ELF nor
the compiled probe is executed.

## Result

The complete FDE at **`0x2421010..0x242120b` (507 bytes)** sets an entry's
value and returns an occupied entry. This operation was absent from the
integrated `Entry` API. The new implementation handles both storage forms.
On an occupied entry, it moves out the previous value, stores the incoming
value, drops the previous value and returns the entry. The source tests
check the order when the previous destructor panics, as well as ring wrap,
vacant insertion, tree insertion and invalid occupied indices.

**The compiled candidate is not a match.** Two independent rustc invocations
produce the same unmodified 475-byte function. The registry retains both full
extents as `extent-mismatch`. It has no normalization masks, aligned-byte
metrics or matched-window credit. No twin or helper receives credit. All
component gates and the unknown function denominator are unchanged.

## Observations

All coordinates below are ELF virtual addresses. `target.asm` preserves the
complete focused disassembly; `records.json` records the FDE and source body
hashes, references, unwind records and helper observations.

- `0x2421037` tests the outer entry tag. The occupied path uses either the
  tree cursor or the deque's logical index. Values have stride 112; deque
  rows have stride 120 with their value at offset eight.
- `0x24210c9..0x2421102` moves the old value to the stack. The incoming value
  is stored at `0x2421106..0x2421140`, before the old-value drop at
  `0x2421148`. Thus an old destructor failure occurs after replacement.
- A vacant tree entry calls `0x26de9a0` at `0x242107a`. A vacant deque entry
  copies the key and value into a row and calls `0x24bd3b0` at `0x24211b0`.
- The bounds-error path calls `expect_failed` through `0x64df770`, resolving
  to `0x1680bd0`, with the full 20-byte `Out of bounds access` message and
  `base/src/l1_map/entry.rs:64:17` Location.
- The landing pad at `0x24211f8` drops the incoming value via the **same**
  destructor `0x2437680`, then calls `_Unwind_Resume` at `0x63f0a50`.
- That 189-byte destructor frees byte buffers at offsets 0 and 24, an optional
  byte buffer at offset 72, and a vector at offset 48 whose elements are
  24-byte byte buffers. Its five static deallocator references all resolve
  through `0x64df4a0` to `sdallocx` at `0x635de30`.

The direct-call scan found `0x2c4b808` in the complete dispatcher FDE
`0x2c47660..0x2c4d2e9`. Decoding from its FDE start confirms the instruction
boundary and the three pointer arguments (`caller-excerpt.asm`). The
[annotation packet](../RE-010-node115-exchange-annotation/README.md) independently
identifies this arm as `setPerpAnnotation`, with category, description,
keywords, optional display name and a three-word clock at offset 96. This
packet checks the caller edge statically; it does not rerun that packet's
emulation.

## Inferences and limits

`Entry::insert_entry` is an inferred name, not a recovered symbol. The probe's
key is `u64`; the 112-byte value is `(String, String, Option<String>,
Vec<String>, u64, u64)`. This is a layout representative. The helper body alone does not
establish the application types. The annotation caller explains the final
three clock words, but the probe does not encode their validity constraints.

The independently compiled tree helper (473 bytes) and value drop (189 bytes)
have equal instruction bytes outside their own linker fields. That is
supporting shape evidence only, not transitive closure. The deque helper is
321 bytes versus the target's 322. The target entry copies a tree helper's
result from a temporary; the candidate writes it directly to the return
slot. The entry also has different registers, stack size and unwind encoding.
It must not be truncated, padded, placed, or registered as a masked twin.

Exploratory one-unit builds inlined collection code and were much larger.
Changing unit counts and trying a 32-bit key or a struct value did not give a
507-byte match. The repeatable result retained here is the 16-unit build;
other trials are not credited evidence. The next question is which original
entry representation or compilation context prevents the tree return-slot
optimization. This packet does not establish that compiler partitioning alone
is the cause.

## Reproduction

```sh
python3 research/work-items/RE-001-i3906-a-entry-replacement/verify.py
python3 research/work-items/RE-001-i3906-a-entry-replacement/verify.py --static
python3 -m unittest -v tests/test_foundation_a_entry_replacement_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
python3 tools/byte_window_overlaps.py
```

The probe uses rustc 1.95.0 (59807616e 2026-04-14), edition 2021,
optimization 3, ThinLTO, checked overflow, 16 codegen units and
`tikv-jemallocator = 0.6.0`. All dependencies in its lock are local patches;
no crates.io registry URLs are introduced (Issue #11387 / RR-03). This does
not close the node's dependency or system-library lock. The integrated base
crate retains its existing edition and dependency graph.

`verify.py` stages the new integrated method, requests an out-of-line body,
and uses the previously pinned split entry module from
`RE-001-node115-foundation-l1map-insert-calls`. Its indexed borrow preserves
the target diagnostic Location. No binary operands are copied into source.
Two forced recompilations reuse dependency artifacts and compare the complete
linked candidate bytes. GNU Binutils 2.42 and Python 3.12.3 read both images.

The Python controls reject a flipped bit at every source byte, altered
extents, retargeted calls/data, incorrect GOT pointees, changed old-value
store ordering, corrupted unwind records and attempts to turn the negative
candidate into an aligned match. The Rust tests are tests of the recovered
operation; no captured-code execution or full behavior-equivalence claim is
made. `offline.log` records exact commands, outcomes and repository blockers.

##2 Registry update (2026-12-19)

The hourly exact-copy registration (RE-001-node115-exact-copy-registration, commit `60f5eac789`) registered
`node115-xcopy-2421010` over the same extent: the target bytes equal the matched window
`node115-foundation-payload-insert-4da3b30` (0x4da3b30) with equivalent callees and data. The two windows overlapped
and `make catalogue-check` failed with "Overlapping target windows would double count bytes". This uncredited
`extent-mismatch` window and its shard `research/byte-windows/foundation-a-entry-replacement.json` were removed from
the registry; the compiled candidate above still does not match and stays here as a record. The test now checks that
the extent is covered by the exact copy alone.
