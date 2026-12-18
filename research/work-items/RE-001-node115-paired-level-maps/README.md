# RE-001 #3929 · Paired level maps and their tree iterator

Foundation allocation, dependency rust-core. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e63905d80d on origin/main. Static ELF VAs with
exclusive ends. Four unassigned S3 ledger extents. No gate change.

## Observations

Can one compiler destructor reproduce the two adjacent map cleanups and
their shared unwind path? Yes. Each array root has nine direct references.
The listed 837-byte parents pass the address at +168 to their respective
root via an add at +14 and a call at +21.

| Parent | Root FDE | Cleanup | Raw | Outside fields |
|---|---|---|---:|---:|
| 0x18aab80 | 0x187e0c0..0x187e261 | 0x18aaed0 | 382/417 | 377/377 |
| 0x187c3d0 | 0x1882af0..0x1882c91 | 0x187c720 | 381/417 | 377/377 |
| 0x1db8440 | 0x1d97200..0x1d973a1 | 0x1db8790 | 382/417 | 377/377 |

At 0x1d97210 and 0x1d972b5 the loads select offsets zero and 32.
The signed minimum selects a tree. The other arm calls 0x24fa0d0,
then multiplies capacity by 136 using shift and scaled add. Each tree
arm constructs an iterator and calls 0x2480ed0. The same iterator
destination is called at 0x2db1155 inside the 136-byte level entry
0x2db1040, also studied in the
[orderbook packet](../RE-006-level-conversion-2343820/README.md).
The shared exception handler checks the completed element count at
0x1d97381. If the second map remains, it adds 32 and calls 0x1db8790.
The complete direct caller census and instruction bytes for these
parent edges are in census.json. Indirect references are unresolved.

## Inference and comparison

The probe uses an array of two repository L1Maps. The signed key and
128-byte value are stand-ins based on the
[entry layout](../RE-008-node115-l1map-entry-layouts/README.md).
A nested 24-byte-entry map and a deque of 32-byte elements model the
two owned fields. Actual source types and field names remain unknown.
The matching symbol is core::ptr::drop_in_place. Two separate fields
with the same memory layout emit 419 bytes and fail the extent check.

For the three arrays there are 1,145/1,251 raw-equal bytes and 1,131/1,131 equal outside
30 compiler fields. No whole root is raw equal. bodies.bin stores the
one 417-byte symbol once. Each distinct FDE uses the same ten offsets
102, 130, 167, 266, 294, 331, 381, 399, 407, 413. These are four-byte
PLT32 or GOTPCREL fields with addend -4. The only different destination
is at +399. All three destinations match the same complete 208-byte
L1Map cleanup symbol and agree on all five callees. The three cleanup
FDEs, deque drop at 0x24fa0d0 and guard at 0x24b2630 compare outside
their relocations. Those five helpers receive no credit. The five additional
masked root matches include attributed 0x1d9b6b0 and four outside this
lane. They receive no credit.

## Iterator comparison

The fourth FDE at 0x2480ed0..0x24812d6 has 62 direct references,
including calls at +166 and +330 from all three array roots. At
0x2480f2d the code scales a node slot by 128. The nested L1Map is
at +80 and uses a 280-byte leaf or 376-byte internal allocation.
The other owned field at +48 frees 32-byte elements. Both agree with
the probe layout. The matching symbol is core::ptr::drop_in_place
for BTreeMap's IntoIter. The distinction between the drop glue and
an aliased alloc Drop implementation in the stripped node is unresolved.
The allocation here follows the compiled symbol.

Retaining just the two iterator layouts at two codegen units and LLVM
inline threshold 350 reproduces 1,006/1,030 raw bytes, 1,006/1,006
outside six four-byte relocations with addend -4. At threshold 300
the same experiment produced 111 bytes with drop_key_val out of line.

* PLT32 at +24 and +71 calls dying_next at 0x244a820. Its complete
  938 bytes agree outside eight fields, with 906 raw equal. Substituting
  the compiler's other 938-byte dying_next for 24-byte rows leaves
  86 differences outside the same fields. No repeat credit for this
  previously registered helper.
* GOTPCREL at +44 and +1009 uses 0x64df4a0, bound to 0x635de30.
  GOTPCREL at +1022 uses 0x64df830, bound to 0x1680c10. The object
  references sdallocx and unwrap_failed respectively.
* PC32 at +1016 points to 0x642fba8. The 24-byte Location and its
  relocated path match alloc/src/collections/btree/navigate.rs at
  line 600, column 48. The advance helper also uses 0x642fc20 at
  line 198, column 39. The masked twin at 0x5252e30 is out of scope.

## Limits and totals

Across four disjoint target FDEs, 2,151/2,281 raw bytes agree and
2,137/2,137 bytes outside 36 fields agree. All four require relocations.
The paired build still gives 1,257 vs 1,030 bytes for the iterator
and 210 vs 243 bytes for item drop 0x24ac1a0. Both mismatches are
retained in paired_build_extent_gaps. The separate iterator comparison
does not establish that both forms coexist in one rebuild.

The CFA programs agree after trimming trailing zeros and the sampled
objects' full LSDA bytes agree at the target FDEs for the four roots,
three cleanups, deque and dying_next. CIE identity, personality, guard
unwind, transitive runtime code, indirect references, other data,
vtable coverage and whole-ELF placement remain open. Next test the two
hashbrown tables in the 837-byte enclosing drops against IndexMap.

## Reproduce

From the repo root on Linux x86-64 using Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 and cached locked dependencies of the
upper-struct-drop-glue harness. No captured code or probe is executed.
The script builds the jemallocator dependency offline and compiles each
probe twice with ThinLTO and overflow checks. The paired build uses 16
codegen units and inline threshold 300. The iterator build uses 2 and
350. These are probe settings. The compiler and
source hashes and commands are in census.json. Negative controls cover
a changed opcode, a one-byte truncation, every redirected displacement
and the separate-field layout. See offline.log for output.

```sh
p=research/work-items/RE-001-node115-paired-level-maps
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use `python3 -B "$p/census.py" --generate` for initial evidence generation.
Use `python3 -B "$p/census.py" --register` and `make catalogue` for
registration in dep-rust-core-02.json via the census registrar.
