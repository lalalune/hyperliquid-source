# RE-001 #3906 and RE-002 #11364 · Unwinding nine parallel map collectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. The captured node and the probes were never run.
The reference tree was 7bcf21c3e81. This change has no UI.

## Question and result

Which calls during parallel collection have cleanup landing pads, and which
row models reproduce the complete unwind data, including padding? The
[earlier eight collectors](../RE-001-parallel-map-3c6d480/) and the
[nested collector](../RE-001-parallel-nested-3c6e0e0/) supplied the Rust
models, original compiler bytes, target call sites and relocation plans.

All nine complete compiler functions agree after placement, 3,498 bytes
across 97 call operands. The CFA programs, CIEs, personality, exception
tables and types agree under the [unwind comparator](../../../tools/unwind_compare_115.py).
The [eight new verdicts](results.tsv) cover 3,115 bytes. The 383-byte deficit
collector already had an exact result. These functions already had registered
code. Neither the code total nor any component gate changes.

## Call sites and cleanup

Each row lists an observed target address and the compiler layout used for
comparison. The final column gives offsets from function start. Each is a
landing pad for an exception during a cleanup call with action 1 and filter −1.
The instruction at the pad calls through 0x64df4c0 to 0x1680cab, identified
as `panic_in_cleanup` by the relocation symbol.

| Collector | Layout | Bytes | Calls | Landing pads for action 1 |
|---|---|---:|---:|---|
| 0x3c6d480 | flag | 412 | 8 | none |
| 0x3c6d620 | tree | 389 | 13 | +0x14f, +0x164, +0x17f |
| 0x3c6d7b0 | spot | 394 | 8 | none |
| 0x3c6d940 | funding | 379 | 13 | +0x175 |
| 0x3c6dac0 | pair | 379 | 13 | +0x145, +0x175 |
| 0x3c6dc40 | rank | 389 | 8 | none |
| 0x3c6ddd0 | words | 394 | 8 | none |
| 0x3c6df60 | deficit | 383 | 13 | +0x179 |
| 0x3c6e0e0 | split | 379 | 13 | +0x145, +0x15a, +0x175 |

[Calls](calls.json) lists each instruction offset, its landing pad offset and
its action index in the language-specific data area (LSDA). The three cases
with 379 bytes have different cleanup paths. At +0x13e the funding collector
has a zero pad. The pair and split collectors both have a pad at +0x145.
Only split also has a pad at +0x15a. In all five 13-call functions the
last action-1 pad skips the call to `_Unwind_Resume`.

Across the nine functions, 32 calls have nonzero pads with action zero,
10 have action 1, 42 are in ranges with pad zero and 13 lie outside the
listed ranges. A null entry denotes a gap in the call-site table. For
example, each insertion sort call lies in a gap, whereas the tree
construction call is covered by an explicit zero pad. Neither observation
alone proves whether a callee can unwind.

## Evidence and limits

[Replay](replay.py) requires whole compiler symbols and their actual ELF
relocation entries. It checks each caller and the old and new compiler bodies,
then places only four-byte PLT32 and GOTPCREL call operands with addend −4 at
the observed destinations. All instruction bytes must then agree. The
comparison checks GOT slots and the resume stub. For names only, the check
allows a section prefix, LLVM suffix and Rayon crate disambiguator to vary.
It neither strips CFA padding nor adds padding to an LSDA. The records use
the parsed LSDA extent. The earlier packets also retained alignment bytes
between tables.

The [compiler records](records.json) include three controls from the same
builds. Replacing an optional vector with a plain vector preserves length
at 0x3c6dac0, changes four bytes outside that control's fields and changes
the LSDA. Inlining the packing logic in the nested collector's flat
model produces 373 bytes and a different LSDA. Replacing two byte flags
with two booleans preserves both code and unwind data. These comparisons
do not determine the original types, the parallel producer's transformation
or the implementations of the called helpers.

## Reproduction

From the repository root with the pinned target, Rust 1.95.0 and Capstone,
run the following. The two existing build scripts use locked, offline Rayon
dependencies and a no-op linker. [Offline results](offline.log) include the
clean rebuild, saved replay and boundary and corruption controls.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-parallel
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_parallel_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
