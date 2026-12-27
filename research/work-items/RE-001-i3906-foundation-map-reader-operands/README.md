# RE-001 #3906 · Data referenced by the Foundation JSON map readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison at main `cf8c778ce95`. Change type is non-UI.
Do the compiler objects behind these readers contain the same data as
the ELF at the addresses the linked instructions reference?

## Result

All **1,842** previously unrecorded operands in four groups of the
[five-component audit](../RE-001-node115-five-operand-audit/) match
with the 1.0.152 build and explicit path mapping described below. These
are 336 distinct reader functions and 313 distinct destinations. The
earlier audit had 9,039 unrecorded Foundation fields. This comparison
accounts for 20.4% of that historical set. Data windows already cover
the destinations. This adds no code or data bytes to the registry.

| Original evidence | Compiled models used | Readers | Locations | Visitor vtables | Strings |
|---|---:|---:|---:|---:|---:|
| [First build](../RE-002-node115-elf-json-small-map/) | 62 | 253 | 1,221 | 242 | 0 |
| [Wave 2](../RE-001-node115-foundation-small-map-json-wave2/) | 15 | 31 | 78 | 12 | 1 |
| [Wave 3](../RE-001-node115-foundation-small-map-json-wave3/) | 4 | 6 | 10 | 1 | 1 |
| [Wave 4](../RE-001-node115-foundation-small-map-json-wave4/) | 22 | 46 | 230 | 46 | 0 |

The [ledger](operands.tsv) gives the #115 function VA, decimal field
offset, build and model index, constant index, decoded address, content
and inner pointer for every source row. Its model IDs index the original
packets' records. [Compiler evidence](objects.json) records the input
hashes, symbol and variant for each model, unplaced headers and leaves.
The copies at 0x37a1460 and 0x374a000 reuse models from 0x37b5850 and
0x2795810. Both are checked at their own linked destinations. The
[earlier registration](../RE-001-node115-exact-copy-registration/)
still records differing calls in those copies.

## What the bytes establish

* The 1,539 source references resolve to eleven 24-byte Rust locations.
  Two groups of 602 point to lines 1434 and 1445 of `de.rs`, column 17.
  The other 335 point to `read.rs` at 570:9. The comparison includes
  the file length, line, column and full path reached through the pointer.
* Each of the 301 vtables has a zero drop slot, size zero, alignment one
  and one method. The method points to 0x2772ff0 in 149 cases, 0x36cce90
  in 150 and 0x5941c70 in two. All three complete 25-byte functions
  reproduce the same formatter and 29-byte text `a map or a sequence of tuples`.
  The extent here is 32 bytes. The audit's generic object preview can
  also show the following table.
* The two remaining references load the 13 bytes `duplicate key` at
  0x79dce8.

Extraction uses the complete post-ThinLTO symbol with its original body
and full list of relocation offsets, kinds and addends. It resolves data
across object files within one link. For reader code only, four bytes at
each recorded PC32, PLT32 or GOTPCREL site are excluded from the initial
comparison against the exact FDE. Every audited field must then be the
zero PC32 displacement of a RIP-relative LEA with addend −4. The linked
address must equal the field end plus its signed displacement.
The compiler's absolute pointer field is zero in the file on each side.
Replay checks the full header, the dynamic relocation position and the
referent. It compares the formatter outside its sole PC32 field and
follows that field to the literal. No data bytes are masked.

## Version control and limits

The [control](control.json) retains the original vendored serde_json
1.0.154 builds. They reproduce the reader code, but the 335 references
to `read.rs` point to line **597**. Five target addresses show this
difference, including 149 sites at 0x64528a0 and 150 at 0x6478240.
The vendored 1.0.152 source puts the index increment on line **570**.
Both builds remap just the vendored serde_json directory to the prefix
observed in the node. The raw line and column come from the compiler.

With 1.0.152, the original wave-four driver with 40 auxiliary readers
failed to reproduce 21 of 22 models. Using 38 in the four-unit builds
restored those bodies. The six-unit build still uses 40. These are
source and partitioning choices that reproduce the evidence. The
version, original paths and exact compilation settings remain inferred.
The earlier audit and 1.0.154 results stand. The comparison does not
prove a unique type, helper closure, independent link layout or identity.

## Offline reproduction

Run from the repository root with Rust 1.95.0, Python 3 and Capstone.
The [build](build.sh) stages copies of the earlier probes, checks the
offline lockfile changes and reuses their original object-only builds.
Neither the node nor the probes execute. The combined command rebuilds
both versions. Omit `--control` to reuse the saved 1.0.154 evidence.

```sh
p=research/work-items/RE-001-i3906-foundation-map-reader-operands
bash "$p/build.sh" --control
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_map_reader_operands_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) includes the rebuilt and saved comparisons.
The tests alter source and model hashes, code, field coverage, addresses,
method targets and each distinct constant's bytes and leaves.
