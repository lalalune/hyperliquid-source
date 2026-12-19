# RE-007 #3916 · Which built-in tier slots can require replacement cleanup?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `384836c2c7`. All node addresses are ELF VAs, ends exclusive.
The initializer at **0x38dfb50..0x38e00fa** is one complete 1,450-byte
.eh_frame extent. The new comparison is an **extent mismatch** against
1,467 bytes. Zero aligned bytes credited. No gate change.

## Evidence

The [inventory](../RE-007-node115-risk-function-inventory/recount.tsv)
lists this function as a lead with two callers. The stronger evidence for
risk attribution is the built-in tier store, shared conversion with
[custom margin tables](../RE-007-node115-margin-table-snapshot-load/)
and the [resolver](../RE-007-node115-margin-resolver/). The RELATIVE
addend at 0x64fb8f0 selects this initializer. Its 8,200-byte unrelocated
cell agrees with the probe. The first object relocation selects the
FnOnce symbol, which the verifier follows to its own FDE. Only the
first 50 slots are on the resolver's built-in branch. This packet
does not infer supported margin IDs from the larger initialized array.

[offline.log](offline.log) has both complete disassemblies, with offsets
from each start and raw bytes. Calls in those listings use a zero base.
[records.json](records.json) resolves the node operands at their actual
VAs, pairs all 14 compiler references and retains both unwind records.

### Normal returns

The earlier [cell analysis](../RE-002-i3929-elf-margin-init/) established
the empty fill and matched helpers across multiple builds. Here a single
build supplies all three normal loop callees and the tree cleanup.
The checked instructions give the following induction, assuming ordinary
Rust ownership, valid returned values and the ABI of those callees.

* The fills use 64 groups of eight 16-byte stores. The checker expands
  each displacement and vector source. They tile 8,192 bytes exactly,
  repeating the four words (0, 8, 0, 0) from 0x458820. The node array
  starts at RSP+0xc8, the object array at RSP+0xe8.
* Initially R15 is 1. At +0x104 the node starts a fresh empty map and
  prepares a vacant zero key with no existing edge. The row has zero
  qwords at +0 and +16 and the low byte of R15 at +24. The second word
  is unspecified. The Rust interpretation is an absent upper bound,
  zero deduction and nonzero leverage. The insertion call at +0x155
  selects 0x370dff0. Its test at 0x370e004 selects the empty-leaf arm
  0x370e051. On success it stores the root, zero height, key at +0x168,
  a 32-byte value at +0 and increments the length at 0x370e0c5.
* Node +0x15a saves the current index and +0x15f increments R15 before
  collection. At +0x179 SETNE consumes the still-live flags of the
  root test at +0x16a. Both iterator ends receive the same presence,
  zero, root and height. The length is the map length for a present
  root and zero otherwise. Rust +0x173 branches around construction
  of the inactive payload instead. Both send the iterator to 0x3db1bd0
  then pass its vector to 0x3cc5bd0. The single-row case skips sorting
  at 0x3cc5bf5 and uses the small path at 0x3cc5c12 after deduplication.
* The destination uses the **saved** index i at +0x1cf. At the start
  of this iteration only indices 1 through i−1 have been replaced.
  The capacity at array + 32i is therefore zero. NEG at +0x1ee sets
  both OF and CF to zero. JNO goes to +0x420 and JAE goes directly to
  +0xd7. Thus neither the old-tree destruction nor the deque free is
  needed on this path. The two stores replace exactly [32i,32i+32).
  The last test uses the saved index against 255, including the final
  write at [8160,8192). Rust retains i in R12, compares at +0xfc and
  advances with a flag-preserving LEA. Its JNO and JAE at +0x20e and
  +0x430 also bypass both old-value destructors. Slot zero remains
  empty. This argument excludes unwinding and helper writes outside
  their modeled inputs. The interval expansion checks the bounds,
  while the invariant is a manual inference from the checked blocks.

### Exceptional edges

The two LSDAs have seven rows each. The verifier resolves all protected
calls to their landing pads by PC. Offsets are relative to each body.

| Protected call | Node call → pad | Rust call → pad |
|---|---|---|
| Insert | 155 → 57b | 166 → 58c |
| Collect, convert | 1bf, 1ca → 58a | 1de, 1e9 → 59b |
| Unwrap failure | 573 → 5a8 | 584 → 5b9 |
| Tree drop, array drop | 583, 595 → 5a2 | 594, 5a6 → 5b3 |

All offsets in this table are hexadecimal. Insertion cleanup first drops
the tree and joins the array cleanup after its exception save. The
collector takes ownership of the tree, so its landing pad starts with
the array. The unwrap edge lands on UD2. Both drops use action one,
filter −1, reaching panic_in_cleanup. This describes static metadata
and branches only. Personality and CIE agree, CFA and LSDA bytes differ.

## Implementation and comparison

[margin.rs](margin.rs) combines the MIT LazyLock probe with the
[shared tier and sort implementation](../RE-001-node115-l1-margin-closure/tiers.rs).
An inclusive u8 range expresses the observed final comparison. A separate
finish function keeps the conversion after deduplication. Two other
generic users retain the nonempty insertion and collection specializations.
The original module partition and types remain inferred.

| Same-build helper | Node / object bytes | Raw equal | Outside RELAs |
|---|---:|---:|---:|
| 0x370dff0 vacant insertion | 292 / 292 | 268 | 268 / 268 |
| 0x3db1bd0 collection | 689 / 689 | 634 | 633 / 633 |
| 0x3cc5bd0 tier conversion | 294 / 294 | 269 | 266 / 266 |
| 0x38f0b50 tree cleanup | 139 / 139 | 136 | 135 / 135 |
| 0x38f1390 array cleanup | 941 / 925 | unequal length | unaligned |

These helpers already have windows. No second registrations. Only the
four equal-length helper comparisons exclude four-byte object PC32,
PLT32 or GOTPCREL fields. The conversion has four extra trailing
DW_CFA_nop bytes. The other three parsed unwind records match.
No masks apply to the initializer. Its frame, iterator construction,
registers and block positions differ. No nested relocation closure,
global layout, allocator implementation, Once vtable equivalence,
runtime behavior or whole-component denominator is claimed. Next
isolate the 16-byte array-drop discrepancy and the effect of the
iterator presence branch on temporary reuse.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. From repository root, with a fresh
output directory, use the following commands. The build uses the locked
vendored allocator graph, 16 codegen units and ThinLTO import limit 150.
No executable is run. The verifier compares two independent rustc outputs
and rejects changes to the terminal index, row stride, capacity branch,
copy size, iterator presence and insertion landing pad on each side.
Only the initial export used --write.

```sh
p=research/work-items/RE-007-risk-builtin-tier-init
taskset -c 0-3 bash "$p/build.sh" work/builtin-replay
python3 -B "$p/verify.py" work/builtin-replay > work/builtin-replay.log
cmp "$p/offline.log" work/builtin-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
```
