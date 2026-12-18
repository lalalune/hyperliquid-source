# RE-012 #3911 | Can the drain share the lazy writer and flush in one link?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f62b66a1da with the parent delay table and drain packets and the
sibling split [timestamp link](../timestamp/README.md). Addresses are ELF VAs.
This is an integration comparison. The [foundation
experiment](../../RE-001-node115-foundation-liner/README.md) used two different
codegen-unit settings for the writer and its destructor. No new registry
windows, ownership, twin or gate credit.

## Observations

The call at 0x4fcaf9a reaches 0x47718a0 through slot 0x64e70a0.
The drain operand at +654 and record writer 0x14c37f0 operands at +24
and +93 all resolve to [0x14c3950, 0x14c3ab2). A comparison at
0x14c3969 checks the word at offset 24. On initialization the accessor
calls 0x15b6b70 at 0x14c39f5, requests 0x4000 bytes at 0x14c3a05,
and calls 0x14c48d0 at 0x14c3a1b. The failure call at 0x14c3a57
reaches 0x14c3ac0. Its path formatter at 0x1500960, two-argument
template at 0x4304a5 and site at 0x63f8e10 distinguish this panic
from the same-length child-process error in the foundation packet.
The target location is base/src/liner.rs line 75 column 29.
The rebuild points to joined-3911/location.rs line 101 column 49.
The checker follows both pointers and checks the rebuild's panic token.

At 0x15b6b94 the unsigned length comparison against 383 branches
above that value to 0x15b6c58. The short path copies the bytes and
appends NUL, then calls the validator through 0x64e0a30. The long path
takes the callback 0x5c810e0 and calls 0x5c78c10. Both paths reference
the same 42-byte invalid-name message through 0x64c2fb8. Both reach
0x5c97060, which has two open64 calls and an errno import. The two
invalid-option branches there reference separate strings at
0x949b01 and 0x949b3b. This is static evidence only.

## Reconstruction and controls

[build.py](build.py) preserves the path clone, append/create flags,
error formatting and capacity from the independent Rust parent.
It specializes the inlined accessor with an explicit match, returning
an existing buffer or calling Option::insert on the empty branch.
That source spelling and inlining choice are inferences. The previous
split build with get_or_insert_with yielded a 36-byte accessor and
a separate 343-byte helper. A control with the same inline hint but
an is_none check, assignment and unwrap yields 354 bytes with eight
non-field differences at offsets 14 through 21. The control does
not qualify.

Two builds of the match variant reproduce [these records](records.json).
All 13 complete FDE and ELF symbol pairs agree outside 68 four-byte
.rela.text fields. Of 2,788 bytes, 2,543 are equal raw and all 2,516
outside fields agree. Only the 273-byte 0x167e030 validator is raw-equal.
The other twelve are relocation-qualified only. The [log](offline.log)
gives individual counts. The preceding flush lines are checks of the
parent chain in each of the five builds, excluded from these totals.

* The checker follows actual PC32, PLT32 and GOTPCREL operands and
  verifies section addends, imports, GOT destinations, literals and
  repeated references. It checks lengths 382, 383 and 384 against
  the decoded guard and branch destination, rejects both one-byte
  length changes and flips one low bit at every body position.
* The CFI programs and decoded call sites agree. For seven bodies
  with LSDAs it compares bytes through the last call site or the
  panic filter and empty specification and resolves each personality
  against the drain. The parent decoder excludes placement-dependent
  CIE and personality displacements. Section padding is outside scope.
* The timestamp replay checks the table, rotation, frame, collector,
  formatter, record and flush in these same links. The optional writer
  destructor reaches the very same flush as the record and drain.
  Its error call and the flush error call use native 0x1538380.
  The path panic and record use 0x14c4d00. The link still folds these
  into one 209-byte function. Neither address contributes to the 13.

## Buffered-file destructor

A second pair of links retains the drop addresses for BufWriter<File>,
its Option and std::io::Error in the binary crate. The report and
location libraries are unchanged. Each link passes the 13 checks above.
The new driver roots give distinct 103-byte and 133-byte optional
buffer drops, as required by 0x4770030 and 0x14c48d0. The
[earlier split release](../../RE-012-node115-lz4-timing/split-release/README.md)
left buffer finalization external. These links resolve the real standard
library Drop method behind that edge.

* At 0x47705ac the native outer destructor calls 0x4779700. Its
  unwind path at 0x477061e calls 0x4770030, which also reaches
  0x4779700. The 103-byte cleanup matches 81 raw and all 79 bytes
  outside six fields. The 442-byte Drop method matches 378 raw and
  all 374 outside 17 fields. It uses write, errno, memmove, the
  buffered-write failure message at 0x6496c78, two sysroot panic
  locations and the flush guard. Both native error edges reach
  0x4779250. These two new comparisons cover 545 bytes in this
  experiment. They are separate from the primary 13.
* The Drop method has four fewer trailing DW_CFA_nop bytes in the
  rebuild. Its seven call sites and 49 LSDA bytes through the empty
  specification agree. The optional cleanup has matching CFI and
  12 LSDA bytes. The 206-byte error drop compares at 187 raw, 186
  outside five fields. The driver emits a distinct copy from the
  formatter, while the target shares 0x4779250. This repeated
  address adds no coverage. The checker follows the actual two
  incoming native calls but uses the extra driver root to select
  the rebuilt cleanup. The outer destructor still does not match.

## Remaining gaps

The outer writer destructor 0x4770570 grew to 456 bytes against 213.
The Unix option error constructor is 258 vs 265 at 0x5c700a0.
malloc, sdallocx and realloc are 178/194, 152/165 and 3784/7975 bytes
respectively (source/target). A bound formatter, panic or allocator
slot does not establish its downstream code or data. The numeric
entry writers and other drain helpers remain open. Next separate the
lazy open path from the outer destructor without losing the shared
flush. No whole-link equivalence or original build settings inferred.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0 with LLVM 22.1.2,
Python 3.12 and GNU objdump 2.42. The [joined build](../joined/build.py)
uses the locked sequence dependencies, seven report units, two location
units and a 16-unit ThinLTO driver with --emit-relocs. No driver or
captured artifact runs.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain/lazy
export CARGO_BUILD_JOBS=3 CARGO_NET_OFFLINE=true
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x14c3950 --stop-address=0x14c3ab2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x15b6b70 --stop-address=0x15b6c94 artifacts/node/115/hl-node
python3 -B "$p/build.py"
python3 -B "$p/check.py" >work/lazy-check.log
diff -u "$p/offline.log" work/lazy-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
