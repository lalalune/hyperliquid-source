# RE-001 · Scalar L1Map removal in two callers

Foundation utilities, #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses before load bias. The comparison base
is `f097a6dede96df2b81c5e5a28c77ac7cd7e805aa`. Both root ranges were
absent from that registry. The Rust inputs and their lock files were unchanged
between the initial builds and this base.

## Question

The [replacement study](../RE-001-node115-l1map-replacements/README.md)
found two direct calls into a 613-byte function, but the 16-unit build
produced 750 bytes for removal. Does the existing
[base implementation](../../../src/node115-base/src/l1_map.rs) explain the
entire function, including the unwind path? Can a caller distinguish it
from other instruction matches?

## Compiler and target observations

The [probe](probe.rs) takes addresses of the actual generic functions.
Separate builds use unsigned keys and either u64 or i64 values as layout
representatives. The Rust 1.95.0 ThinLTO objects give two different
`L1Map::remove` symbols. In both cases the complete sections are 889, 613
and 750 bytes for 4, 8 and 16 codegen units respectively. Only the 8-unit
build has the target extent. [Compiler exports](compiler.json) retain all
six original sections, including the four size misses. No clipping or
padding was used. [bodies.bin](bodies.bin) contains the two unedited
613-byte sections in record order.

Of 35 distinct .text FDE starts with this extent, only two match outside
the six 4-byte PLT32 operands per function. The operands start at offsets
36, 177, 327, 455, 557 and 609. Their addends are -4. No other code bytes
are masked. [Records](records.json) preserve every raw difference offset
for both hits and the first non-field disagreement for each of the other 33.
Both targets have 594 raw equal bytes, 19 different bytes inside the
operands and 589 of 589 equal bytes outside them. In total 1,188 of
1,226 bytes match directly. Both functions are relocation-qualified,
neither is raw equal, and there are no unaccounted mismatches in these
two ranges. Only the two parent extents are registered.

| Half-open root range | Tree removal | Collection | FDE | LSDA |
|---|---|---|---|---|
| 0x4ddd300–0x4ddd565 | 0x51d6730 | 0x5b86cf0 | 0x12fa680 | 0x379500 |
| 0x4ddda90–0x4dddcf5 | 0x51d6f00 | 0x5ba66c0 | 0x12fa77c | 0x379568 |

Both call the same ring search at 0x57f47c0, iterator at 0x51db960,
wrap copy at 0x580cf10 and PLT entry for `_Unwind_Resume` at 0x63f0a50.
In each fresh build, four of the five internal child bodies match outside
their own compiler fields. Search matches all 289 bytes and its two local
symbols alias a single section. The two tree targets have the same
second-level destinations as one another. The two collection targets do
as well. Their first-level addresses still differ. A helper swap is
invisible to the mask and rejected by the destination check.

**Retained disagreement.** The fresh 938-byte `dying_next` has only 145
raw equal bytes, with 766 differences outside its own fields. The previous
independent sysroot witness for 0x51db960 is checked separately by the
replacement study's helper replay. It is never used in place of the
fresh iterator. No new helper credit or joint linked-build claim follows.

## Calls and control flow

* In the FDE at 0x55e3770, calls at 0x55e42dc and 0x55e481e reach the
  first root. The caller checks AL and uses RDX or zero in the subsequent
  unsigned arithmetic. Its entry path also calls 0x5b86cf0.
* In the FDE at 0x55a6f90, the load at 0x55a7116 yields the row key.
  The multiply-high and shift by 11 compute unsigned division by 10,000.
  For multiplier M, `10000 * M = 2^75 + 432`. For a 64-bit key the
  excess is strictly less than 1/10,000, too small to carry the largest
  possible remainder. The bounds check precedes the 0x510 stride.
  After a sentinel check at +0x378, the caller loads the pointer at
  +0x4a0 and adds 0x30. A zero tag branches to 0x55a7090, takes the
  key address at RSP+0x68 and calls the second root at 0x55a7095.
  A nonzero tag supplies the key and adjacent value to the existing
  insert at 0x4dd5560. Its call at +0xc8 reaches the same 0x5ba66c0.
* Calls at 0x5394e78 and 0x539fc98 also reach the second root. Each
  passes R15 and the address RSP+0x240. These five observations are
  positive caller evidence. They do not exclude indirect callers.

At root +0x3f, `49 83 fc 20` compares the post-operation length
against 32. The unsigned comparison combines with the tree marker.
A tree miss can therefore demote. The ring hit loads a value at row
offset 8 with stride 16. The landing pad at +0x246 installs the new
ring and zero head before resuming unwind. Each compiler LSDA is
24 bytes with a single protected interval [+0x1c0, +0x1cb) around
the iterator call. The verifier resolves the backward CIE reference,
function and LSDA pointers, and the indirect personality slot. All
84 bytes of each FDE and the shared 32-byte CIE at 0x103d604 agree
after encoding those fields. The two exception tables agree verbatim.

## Inference and limits

This supports the integrated hybrid map removal semantics and two
different caller paths. Either representative passes the instruction
comparison for either root. Their assignment is conventional. Original
types, names, compiler partition, exact link placement and the reason
for the iterator discrepancy remain open. The next comparison should
vary the iterator compilation context while preserving all six root
edges. This is partial evidence for #3906. No full function denominator,
whole ELF comparison, live execution or gate change is claimed.

## Offline reproduction

Use Python 3.14, Linux x86-64 and rustc 1.95.0 with LLVM 22.1.2.
The [build script](build.sh) uses the locked base and existing allocator
probe with Cargo offline. Only the locally compiled Rust tests run.

```sh
p=research/work-items/RE-001-node115-l1map-scalar-removal
d=$(mktemp -d work/removal.XXXXXX)
for run in b c; do
    bash "$p/build.sh" "$d/$run"
    python3 "$p/verify.py" --objects "$d/$run"
done
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_l1map_scalar_removal_115.py tests/test_l1map_replacements_115.py
python3 tools/byte_window_overlaps.py
```

[Offline output](offline.log) includes the fresh object comparisons.
The controls cover wrapped rows, high-bit keys, absent and zero values,
31/32/33 rows, repeated misses and a full promotion/demotion cycle.
The Python tests corrupt all 12 displacements, the threshold, the
sibling map path, the exception table and CFI. New code is MIT.
The dependencies and compiler excerpts keep their existing terms.

### Alternate source root

A third offline build used the same tracked base and allocator files
under another source root, with the remaining dependency directories
linked to the same checkout. The full initial JSON comparison failed.
Two local function roles (map removal and ring search) changed five Rust
hashes in total, including the search alias. Six ThinLTO numeric suffixes
on iterator and wrap-copy symbols also changed. The offline log records
the exact substitutions. Applying those substitutions to compiler.json
recovers the alternate export. The verifier resolves each reference
within its own compiler objects first, then requires a one-to-one name
mapping, identical mangled stems and exact equality everywhere else.
No code, displacement, section contents, CFI or exception data are
normalized for this source-root check.

To repeat the path test, run the commands above in a second checkout at
a different absolute path and use the same toolchain. Suffix values
depend on the path. The two root identities must stay distinct.

### Shared ring-search section on a fresh checkout

Replaying the submitted objects at two fresh source roots exposed a
[failed comparison](search-alias.log). In one scalar build the CGU8 ELF
section used the called search symbol as its label. In the archived
build the label was the other search symbol. Comparing the label as an
independent function collapsed two identities despite identical code.

For fresh replay the verifier requires two distinct full-section
`VecDeque::binary_search_by` FUNC symbols with the same zero offset,
289 bytes and no relocations. It associates the called symbol with the
called symbol and the alternate with the alternate. Only the CGU8
search section label can switch roles for comparison. The original
15-identifier bijection still applies. The commands above replay the
check at either root. The export path preserves the actual ELF label.
The archived compiler report, code, target records, six root operands
and unresolved iterator discrepancy are unchanged.
