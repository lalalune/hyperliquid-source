# RE-001 #3914 · OrderBuilderInfo and its sub_builders vector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base `cf51c042c7`. The l1-shared formatter at
`0x5940be0..0x5940cdd` is the only subject of this comparison.
The registry stays unchanged. No byte credit is requested.

## Observations

The PC32 field at offset 141 resolves to `0x64b6c60`. Its callback at
+24 selects the 205-byte FDE at `0x5b08c30`. The latter writes square
brackets, advances by 32 bytes per entry, loads the element table at
`0x64a1950` and uses `0x64dfa40` to call DebugList::entry at
`0x167e150`. The element callback at `0x5941770` is the independently
checked SubBuilder formatter. The two other OrderBuilderInfo field
callbacks are User at `0x4301aa0` and Decibps at `0x5960b20`. The
Decibps callback here takes the value by reference directly. SubBuilder
instead uses the 296-byte reference wrapper at `0x53d4ce0`.

The [SubBuilder probe](../RE-001-node115-l1shared-high-subbuilder/)
with the default codegen unit count emitted a 514-byte vector callback.
Its outer reference body matched outside relocation fields. That
negative control is preserved. Following the RE-009 checkpoint scan
integrated-vectors result, compiling the same Rust sources with 16
ThinLTO codegen units leaves DebugList::entry out of line and matches
all four references of the 205-byte vector formatter. This identifies
one compatible build configuration. The original unit count is unknown.

## Evidence

Change types: non-ui

Test results: Static compilation and offline comparisons using Python
3.12.3, GNU binutils 2.42 and rustc 1.95.0 (59807616e). The probe uses
only std. Neither captured code nor the linked probe runs.

```sh
d=research/work-items/RE-001-node115-l1shared-high-orderbuilder
python3 -B "$d/verify.py"
python3 -B -O -m unittest -v tests/test_l1_shared_high_orderbuilder_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two isolated builds agree on the unlinked section,
linked evidence and comparison. The 11 extra equal bytes in the historical
placed result are excluded here. The unmodified object section matches
**217/253 raw and 213/213 non-relocation bytes**. The original census
remains the attribution record. The verifier checks nine PC32 and one
GOTPCREL field in both object and linked output. Node text lacks
static relocation records. Instruction forms and decoded destinations
are checked in both images, including all six strings and lengths,
three vtables and the GOT target. All 17 helper bodies match outside
their own relocation fields. This includes a fresh replay of the
SubBuilder dispatch under the same compiler options.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
record commands, raw differences, destinations and 34 rejected mutations.
Further references inside the numeric and runtime helpers, external
writers and unwind identity remain open.
