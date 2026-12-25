# RE-009 #3910 · The archive tracker with an eight-byte suffix

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The archive block writer can initialize a row tracker by scanning the
`Eb` prefix. A malformed suffix contributes to the saturating count
without setting either height. Two independent Rust builds reproduce
**1,625 of 1,625 bytes** at `0x51eb190` after placing 41 compiler fields
from other code and data. The corresponding 84-byte frame and 76-byte
exception table also agree in full. This is a bounded result for #3910.
No milestone change.

Reference checkout `cc170c85c3ed64f37a30721dce4d9e42a4cc7a82`.
The [inventory](../RE-009-i3910-storage-function-inventory/) originally
excluded this function as a library lead because the RocksDB source
Location alone could not identify its owner. The complete inline
Storage scan, the direct archive call and the five [related tracker
entries](../RE-009-i3910-table-entry-count/) now support the same
first-party classification. The Rust symbol names the generic
`BTreeMap::Entry::or_insert_with` method. The inlined closure supplies
the Storage-specific seek key, parsing, tracking modes and result
layout. The separately compiled BTree insertion routine and RocksDB
calls keep their own ownership.

## Ownership and observations

All addresses are ELF virtual addresses. The indexed FDE at `0x132fd48`
bounds `0x51eb190..0x51eb7e9` with end excluded. The adjacent frame
records point to exception tables on either side of its 76-byte LSDA
allocation at `0x396118`. The complete body decodes to 339 instructions.
[records.json](records.json) includes the owner instructions, compiler
fields, raw differences, decoded external edges and frame comparison.

* The [archive forwarder](../RE-009-i3910-archive-forward/) calls
  `0x5828a30` at `0x5b579af`. The [archive writer](../RE-009-i3910-archive-private/)
  ties this to the third 248-byte table, with kind 23, a 992-byte row and
  the input height at row offset 544. The writer tests its first word at
  `0x5828a6c` and conditionally calls `0x51eb190` at `0x5828b02`, passing
  the table at writer +32. Only returned tag 2 causes a comparison of
  the incoming height against the word at result +16. The writer calls
  the same full key builder at `0x5828b78`. Whether that constructor
  actually enables tracking is still open.
* The occupied branch returns the leaf base plus 32 times the slot
  index. The vacant branch opens a RocksDB iterator and seeks to the
  table prefix followed by eight zero bytes. It regenerates the prefix
  at `0x57c4620`. The scan does not request row values. Invalid cursors,
  null keys, short keys and a prefix mismatch stop it.
* At `0x51eb3c9` the scan subtracts the prefix length. Only eight further
  bytes take the load and byte swap at `0x51eb3d4` and `0x51eb3d8`.
  Empty suffixes reach a distinct zero-tag path. Other lengths skip
  the load. A matching prefix advances the count even for ignored keys.
  The increment at `0x51eb328` saturates via a conditional move.
* For table kinds 1, 3 and 4 the first valid height returns tag 1
  before advancing. With a valid height, kinds 0, 2 and 5 through 20
  return tag 2 with first, last and count. Kinds 21 through 28,
  including 23, return tag 0 even with valid heights. No valid height
  also gives tag 0. These names and the enum in [entry.rs](entry.rs)
  are inferred from the tests, masks and live result words.
* A completed scan above 5,000 rows forces the argument summary cell
  if needed and computes elapsed time. The two comparisons are at
  `0x51eb481` and `0x51eb51f`. The normal return releases the prefix,
  iterator and read options. The first-height shortcut uses the
  out-of-line iterator destructor. A new map gets a 368-byte leaf.
  The nonempty map calls the insertion helper at `0x4c3b250`.

## Rust reconstruction and independent placement

[build.sh](build.sh) builds a Rust static library with real rocksdb
0.21.0, bindings only for the C interface and tikv-jemallocator 0.6.0.
The lock, bindings and header come from the [table delete probe](../RE-009-node115-db-table-delete/)
and its dependencies. The probe uses the repository's
[argument accessor](../../../src/node115-base/src/build_mode.rs).
The extra roots keep the entry and destructor separate.
[table.rs](table.rs) combines the generic [entry count](../RE-009-i3910-table-entry-count/)
and the optional big-endian part of the [range scan](../RE-009-i3910-storage-dec24-range-scan/).
The error representation and zero-or-one iterator are compiler
hypotheses. The 1,453-byte entry in the earlier writer probe and the
1,623-byte guard control in this packet both leave differences.

The machine code first tests the low bit of the decoded tag at
`0x51eb3e0`. Empty and malformed inputs share the tag clear at
`0x51eb3e4`. The full word comparison with one at `0x51eb3e6` controls
the height update. In [entry.rs](entry.rs), `take_while` on a single
decode result accepts only an explicit part. The fold keeps the
previous option on failure. A separate pattern match consumes that
option. A direct match in `ctl_guard` preserves observed behavior but
folds one tag check, moves the early return and changes register use.
It aligns only 294 of 339 instructions after normalizing direct control
flow destinations and RIP displacements with SequenceMatcher, autojunk
disabled. This alignment is diagnostic only. Both the matching source
and controls use ordinary Rust compilation with no changes to compiler
IR or instruction bytes.

[match.py](match.py) clears the whole subject function, FDE and LSDA
before binding. It repeats with a different fill on a separate build.
[placement.py](placement.py) uses the original **unplaced** sibling
objects at `0x51eb7f0` and `0x51ebd90`. It checks both outside all 41
compiler fields before reading their disjoint operands. The later
[sibling placements](../RE-009-i3910-tracker-placement/) used this
subject as a witness, so their resolved destinations are excluded.

* Fresh compiler comparisons check the two key helpers, both destructors
  and the recursive insertion specialization. The caller selects
  `0x57c48f0`, which calls `0x57c4620`. The insertion template matches
  one FDE and its assertion Location belongs to the neighboring BTree
  Location family. The raw siblings select destructor copies and the
  RocksDB source Location at `0x649e8d0`.
* Registered disjoint runtime bodies, unique relocation slots, imports
  and the unwind PLT establish the external calls. The 107-byte accessor
  at `0x1560a40` identifies the argument cell, force table and Once
  Location. The six referenced constants and their pointers are checked
  separately. As in the sibling work, the initializer itself differs
  between builds of the probe and the node. Helper bodies retain their
  own outstanding relocation masks.
* For each compiler field at offset `k`, placement writes the signed
  displacement `symbol_va + addend - (base + k)` into its four-byte
  placeholder. The unlinked [Rust object slice](primary.bin) matches
  1,466 bytes raw. All **1,461 of 1,461** bytes outside the 164 field
  bytes agree. There are 20 GOTPCREL, 13 PLT32 and eight PC32 fields.
  The [placed result](placed.bin) has no masked bytes. Every decoded
  destination and field offset agrees in order. Shifting each binding
  by one rejects all 41 incorrect placements while leaving the
  comparison outside those fields unchanged.

The program logic and operands were observed during reconstruction.
For the placement test only, the subject body and its two records were
withheld until all displacements had been computed. The saved field
bases, addends and signed results describe the complete calculation.
Both builds reproduce it under different redaction fills.

## Frame and exception table

[frames.py](frames.py) reuses the [tracker unwind decoder](../RE-009-i3910-tracker-data/check.py).
It reads the unlinked Rust FDE, CIE and LSDA exported by the object
checks in [records.json](records.json). It uses the caller's E8 to
obtain the initial PC. The predecessor at `0x51eaff0` has a 64-byte
FDE at `0x132fd08` and a 24-byte aligned exception table at `0x396100`.
Their ends predict both starts. The 84 and 76 compiler bytes end at
the next function's FDE and LSDA. Both neighbors use the CIE at
`0x103d604`. Its 32 bytes agree after binding the unique personality
slot. That shared CIE is outside the two proposed data records.

The three FDE words at offsets 4, 8 and 17 bind the CIE, function and
LSDA. The unlinked records match 149 of 160 bytes, including all 148
bytes outside these words. [frames.bin](frames.bin) matches **160 of
160** without a dynamic relocation. The [comparison](frames.json)
retains the disjoint reads, call boundary checks for all eleven sites
and the withheld header check. The controls reject substitution of the
next table, four shifted starts, two injected dynamic slots and a
one-bit change in each of the 160 bytes. These are data comparisons
separate from the 1,625 code bytes.

## Offline tests and reproduction

[replay.py](replay.py) interprets instruction bytes with the existing
[scan hooks](../RE-009-i3910-archive-scan/) and a synthetic sorted key
store. It interprets the #115 entry, the exact placed bytes at the
same address, the Rust object rebased to `0x10000000`, and the earlier
guard control. Each Rust run reads its entry instructions exclusively
from the corresponding retained compiler bytes. All use the same #115
key builders, concatenation, insertion and destructor helpers. The
allocator, libc, RocksDB calls, clocks, force callback and panic exits
are hooks. No captured program or linked probe runs.

The 609 ordinary cases cross all 29 kinds, three map states and seven
key sets. Eleven more cover a bare prefix, a shorter key, iterator
invalidation, synthetic counter seeds and the 5,000/5,001 threshold
with normal, null-key and cached exits. A normal seek cannot return
the bare or shorter key. These cases explicitly violate its lower
bound. All four also reject a null iterator and a failed leaf
allocation at the expected panic boundaries. All four exercise 309
distinct instructions per entry. The target and both placements of the
matching Rust object exercise identical instruction offsets. They do not exercise stack unwinding
or prove all paths equivalent.

Three compiled controls reverse endianness, use a 5,001 threshold or
wrap the count. Eight mutated target traces test width, byte order,
low-bit test, full tag check, three kind masks and saturation. All diverge as expected.
The stored [offline log](offline.log) records the comparisons.

Use Linux x86-64, Rust 1.95.0, GNU ar, libclang, the locked offline
Cargo inputs, Python 3.12, Capstone 5.0.7 and pyelftools 0.33. From the
repository root, choose fresh names directly under `work/`.

```sh
p=research/work-items/RE-009-i3910-entry8
(cd "$p" && sha256sum -c MANIFEST.sha256)
nice -n 19 bash "$p/build.sh" entry8-a
nice -n 19 bash "$p/build.sh" entry8-b
python3 -B "$p/match.py" work/entry8-a work/entry8-b
python3 -B "$p/replay.py"
python3 -B "$p/frames.py"
```

The independent builds may rename private ThinLTO symbols. The comparison
preserves their alias relationships and requires identical compiler bytes.
`replay.py` uses the five retained unplaced Rust bodies and can also run
without rebuilding the probe. Pass `--sidecar work/entry8-data.json` to
`frames.py` for the two data rows. Joint linkage, the original source
types, tracker activation in the kind 23 constructor, runtime behavior
and full Storage acceptance remain open.
