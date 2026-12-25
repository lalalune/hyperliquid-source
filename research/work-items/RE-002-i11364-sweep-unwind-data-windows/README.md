# RE-002 #11364 · Unwind data windows from builds outside the packets' own crates

- **Component ID**: per window, the owner of the function's registered `.text` window
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, x86-64 Ubuntu 24.04, crates from the local cargo cache only
- **Claim status**: observation. Every registered record is what rustc emitted for a function whose code equals a registered
  window outside relocation fields. Link fields are computed from addresses, and every registered byte equals the node.
- **Static only**: the node is parsed, never executed.

## Why this packet

The unwind sweeps and RE-002-i11364-build-variants compared records but kept only a hash of each, so equal records could
not be registered. [RE-002-i11364-elf-layout-data-w3-unwind-rebuilds](../RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/README.md)
and [-w4-workspace-unwinds](../RE-002-i11364-elf-layout-data-w4-workspace-unwinds/README.md) rebuild every packet that has its own
crate. This packet takes the other builds: feature and codegen-unit variants, single source files, and build
commands that only a packet's README gives.

## Result

| Section | Records | Windows | Bytes | Filled link-field bytes |
| --- | ---: | ---: | ---: | ---: |
| `.eh_frame` | 2,414 | 1,905 | 162,420 | 24,776 |
| `.gcc_except_table` | 1,366 | 1,043 | 79,312 | 0 |
| `.eh_frame_hdr` | 2,414 | 1,933 | 19,312 | 19,312 (all computed) |

261,044 bytes in all. They come from 256 builds ([builds.tsv](builds.tsv)); the largest:

| Build | FDEs registered here |
| --- | ---: |
| `RE-002-node115-elf-root-constructors@cgu4-thin` | 393 |
| `research/work-items/RE-002-node115-state-sequence-writers-c (README commands, 400 s)` | 100 |
| `research/work-items/RE-002-hyper-partition-search (README commands)` | 81 |
| `research/work-items/RE-010-node115-action-signer-entry (README commands)` | 81 |
| `research/work-items/RE-001-node115-foundation-content-text-entries (README commands)` | 67 |
| `research/work-items/RE-001-node115-foundation-l1map-iter-cmp (README commands)` | 59 |
| `research/work-items/RE-005-i3912-eip712-type-builders (README commands)` | 47 |
| `research/work-items/RE-001-node115-foundation-l1map-iter-eq (README commands)` | 39 |

3,899 rebuilt functions are left out, because another packet had registered their bytes by the time of the import.

**Filled bytes are not compiled content.** The windows have `relocations: null`, so the catalogue counts the filled bytes
as equal non-relocation bytes, as for the other unwind shards.

## Method

1. [extract.py](extract.py) runs the builds and looks for wanted records in every object with the matcher of
   [RE-002-node115-unwind-data-windows](../RE-002-node115-unwind-data-windows/README.md). A compiled function counts when its
   record has the window's hash, its size is the window's, its code is equal outside relocation fields, and at least 8 code
   bytes lie outside them. The FDE, its CIE and its table are kept as they are in the object, with their relocations.
   Nothing is downloaded. [copied-crates.tsv](copied-crates.tsv) lists 288 crate archives that this box lacked and that came from
   the caches of the project's other build boxes; each has the checksum that a committed Cargo.lock names.
2. [register.py](register.py) runs that packet's `register.py` unchanged. It computes the CIE pointer (P − C), pc_begin
   (S − P), the LSDA pointer (L − P) and type entries (D − P), and requires the node's bytes. L is read from the node FDE,
   so that field only repeats the node; the table at L is compared byte for byte.
3. [hdr.py](hdr.py) runs the method of
   [RE-002-i11364-elf-layout-data-w2-eh-frame-hdr](../RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/README.md) on these FDEs.

## Controls

`register.py --self-test` rejects a function start one byte later, another CIE, a table four bytes later, the record without
filled fields, and a flipped call-frame byte, plus a type entry bound to the next slot if a table has one.
`hdr.py --self-test` runs seven corruptions of its own method. Output is in [offline.log](offline.log).

## Limits

- The binding is the code, not its call targets.
- A Rust table is taken with the zero bytes that rustc puts after it, up to a multiple of four
  ([RE-002-i11364-section-link](../RE-002-i11364-section-link/README.md), rule 1). The common records and the header are in that packet.
- Windows of the bulk comparison are left to RE-002-node115-unwind-data-windows.
- About 1,000 more packets with unregistered records have build commands in their README that have not been run for records.
  Relocation-only packets give none: their code comes from another packet's build.
- Every import leaves out functions whose records another shard has by then, so these totals shrink when others register first.

## Reproduce

```sh
p=research/work-items/RE-002-i11364-sweep-unwind-data-windows
python3 $p/register.py --check && python3 $p/register.py --self-test
python3 $p/hdr.py --check && python3 $p/hdr.py --self-test
python3 -m unittest tests.test_sweep_unwind_data_windows_11364
(cd $p && sha256sum -c MANIFEST.sha256)
# builds: hours, offline, rustc 1.95.0; records go to work/sweep-unwind-data/extract
python3 $p/extract.py plan
for kind in variants files crates commands; do python3 $p/extract.py $kind work/sweep-unwind-data/$kind.txt; done
python3 $p/register.py && python3 $p/hdr.py
```
