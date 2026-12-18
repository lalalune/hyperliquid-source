# RE-001 #3929 · Walked maps, result drops and HIP-3 dispatch

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane, discovery on ea08a19031 with the map-switch registration.
Which additional .rodata inputs can be proved from compiled objects
when some registered code already has fields linked?

## Evidence

The [walked map](../RE-008-alt-walked-map-decoders/harness/) and
[DEX](../RE-007-node115-dex-registry-identity-batch-12/harness/) builds
yield 88 and five disjoint input sections respectively. The 17,236
bytes break down as 5,152 foundation, 5,712 exchange, 4,076 orderbook
and 2,296 dex-registry, following the registered consumers. ELF VAs
are also file offsets for .rodata. [Records](records.json) list the
consumer VA and length, symbol, unlinked code hash, table VA and size,
and LEAs as offset within code, offset within data and instruction hex.
[Compiled words](linked.bin) follow ascending VA.

* The 8,435-byte LocusMisc reader at 0x19664b0 references 0x4ea4d8,
  0x4ea85c, 0x4ea8a4 and 0x4eac28. The four subtables have 225, 18,
  225 and eight words. Their first destinations are 0x1966555,
  0x1966592, 0x1966855 and 0x196689c. The same unlinked body gives
  independently placed sections at 0x70d3c0 and 0x81ccbc.
* The MainOrHip3 visitor at 0x33900c0 uses five bases in the 2,016
  bytes at 0x75b774. Three instructions reference 0x75bb40. The last
  LEA in code order selects 0x75bec4, while the last seven words use
  0x75bf38. Word `b1 45 c3 02` there lands at 0x33904e9.
* At 0x18889a0 the 276-byte result drop selects seven words via
  `48 8d 0d 6f 57 c2 fe` at +34. Word `9a a8 3d 01` at 0x4ae138
  lands at 0x18889d2. Layout names in the two builds can differ.
* The four TwapTracker sections at 0x4cdb74, 0x5b5798, 0x811fd0 and
  0x81eeac have a third base at +972. At the first location the
  third base is 0x4cdf40 and its first word targets 0x19099fd.
  The [tracker](../RE-006-twap-seq-1846b90/README.md) and
  [value sequence](../RE-001-foundation-value-seq/README.md) packets
  previously checked dispatch in code comparisons. The latter includes
  0x550978. Here the compiler reproduces the full input sections as
  data windows, with overlap exclusion and no new code credit.

## Matching the original inputs

[Replay](walk.py) requires 42 direct compiler hashes. Four linked
tracker bodies are checked against the pre-link hashes in
[windows.json](../RE-006-twap-seq-1846b90/windows.json). The remaining
47 registered inputs differ from the post-ThinLTO code. The
[second](../RE-001-i3906-foundation-l1map-drops-wave2/verify_result.json)
and [third](../RE-001-i3906-foundation-l1map-drops-wave3/verify_result.json)
drop comparisons record 94 placed GOT references to _rjem_sdallocx and
14 PLT references to _Unwind_Resume in these bodies. Verify each
four-byte displacement against its recorded destination, then undo
just these placements in memory on the earlier compiler evidence.
The resulting complete hashes must equal the new unlinked objects.
No captured code supplies source bytes.

The [table comparison](../RE-001-node115-decoder-switch-rodata/tables.py)
requires a whole symbol spanning an exact registered FDE. Only zero
compiler fields for relocation kinds 2, 4, 9, 41 and 42 are skipped in
code. Each reference to the input must be a PC32 LEA implying the same
aligned base. Each zero input word must have a local PC32 relocation.
Compute its signed value as the consumer VA plus symbol offset plus
addend minus the word VA. Capstone and GNU objdump check the destination
from the appropriate base, ordered by data offset.

All 4,309 words match without a data mask. A single base misdirects
1,204 words, including 1,178 invalid instruction starts. In 61
additional placements of repeated inputs all 2,564 words differ from
the first placement by the code shift minus the table shift. Reject
both four-byte shifts and detect independent one-bit changes at the
first, middle and final bytes of every section. See [log](offline.log).

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Run at repository root into
fresh directories. [Build](build.sh) uses vendored locked dependencies,
release ThinLTO, overflow checks, v0 names, saved objects and 16 CGUs
for walked maps. Target linking is disabled. No node or harness runs.

```sh
p=research/work-items/RE-001-node115-walked-switch-rodata
for out in work/walk-first work/walk-second; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/walk.py" "$out" > "$out/replay"
    cmp "$p/offline.log" "$out/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_node115_data_windows tests.test_registry_loss tests.test_byte_window_overlaps
make verify catalogue-check
```

Initial discovery used `--discover --register` and `make catalogue`.
Default replay checks the recorded consumers. This establishes local
section bytes under the observed placement. Generic arguments remain
inferred. Calls, helper identities, other data, unwind, original link
layout and whole-ELF identity remain open. No acceptance gate change.
Next compare outstanding error-dispatch tables at 0x7d7b94 and 0x9179b8.
