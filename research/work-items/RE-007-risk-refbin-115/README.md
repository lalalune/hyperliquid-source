# RE-007 #3916 · ReferenceOracle MessagePack binary fallback at 0x483cdf0

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Can a single Rust build reproduce the extra first-field store, the
byte rejection paths and the owning map cleanup in the #115 reader?

The [earlier probe](../RE-007-risk-oracle-bin/) agreed at 376 of
1,064 positions without a mask. The new full visitor agrees at **940
of 1,064 positions raw and all 932 positions outside the 33 object
relocations**. Register only this replacement. No gate requested.

## Evidence

All addresses are ELF VAs with exclusive ends. The [type inventory](../RE-007-node115-risk-function-inventory/inventory.tsv)
ties 0x483ce19 to the 38-byte expectation at 0x9115da. In the FDE
[0x4c0e870,0x4c10f0d), stores from 0x4c0f862 set up two pointers
and a zero count at stack offsets 0x2f0, 0x2f8 and 0x300. The call
at 0x4c0f889 selects [0x483cdf0,0x483d218), file
[0x483bdf0,0x483c218), FDE 0x12cdf78. The node was read statically.

* Null or exhausted input selects length zero. The two later length
  sites supply one and two. All use 0x47d2d20 and the descriptor at
  0x6499d58 for `struct ReferenceOracle with 4 elements`.
* The first byte feeds 0x588fd70. At +0x88 the reader loads the last
  qword of that 40-byte result from [rsp+0x28]. At +0x8d it writes
  [rsp+0xa0], then at +0xa4 writes the same value to [rsp+0x60].
  The earlier build omitted the first store. This build reproduces
  both, the 0x128 stack reservation and the four-byte alignment NOP
  at +0x33c. The LSDA at 0x353d5c has 14 call-site entries.
* Both 0x588fd70 and 0x58965e0 format an unexpected unsigned byte.
  Distinct vtables 0x64b1b90 and 0x64b1550 select the same method
  at 0x5941c70 and text at 0x9385cf, `a map or a sequence of tuples`.
  The third rejection is inline and uses 0x649ab38, method 0x4d9bf80
  and `struct ReferenceOracleConfigs` at 0x7c8753. There is no fourth
  load. The first byte already rejects every possible value, so later
  byte handling and cleanup are static paths here.
* The second deque release uses stride 32 at +0x30e. Its tree loop
  calls 0x51df460 at +0x346. The first map selects 0x5247c20 or
  0x585d220, then the deque capacity scales by 72 at +0x38e.
  The unwind drops 0x487d200 and 0x486d6f0 reuse these destinations.

## Implementation and comparison

[oracle.rs](oracle.rs) combines the MIT [rmp-serde entry model](../RE-007-risk-reference-oracle-bin/)
with the [inline config rejection](../RE-007-risk-oracle-bin/oracle.rs)
and the project's [L1Map](../../../src/node115-base/src/l1_map.rs).
The rmp-serde slice entry keeps the derived byte specialization
separate. The config visitor inlines the third rejection. Keeping
`L1Map::<Address, Time>::insert` as an additional user of the same map
changes how four Rust codegen units optimize the cleanup. This models
build context. The visitor never calls insert.

The `drop_only` control removes this use. Although the visitor's
unlinked bytes are identical, 0x51df460 differs at 768 unmasked
positions and 0x5247c20 and 0x585d220 build to 206 and 278 bytes
against 248 and 418. The same source with insert retained reproduces
all three. [records.json](records.json) and [offline.log](offline.log)
retain the misses, their sizes, raw code, fields and hashes.

* Both offline builds use separate Cargo output directories, the
  existing locked [manifest](../../../src/node115-risk-question-rmp/Cargo.toml),
  serde 1.0.229, rmp-serde 1.3.0 and tikv-jemallocator 0.6.0. The
  visitor uses Rust 1.95.0, LLVM 22.1.2, edition 2024, opt-level 3,
  checked arithmetic, four codegen units and ThinLTO. The remap
  reproduces the 64-byte #115 serde_core source path referenced by
  the count overflow Location at 0x649cef8, line 1096 column 17.
* [bodies.bin](bodies.bin) contains the complete unplaced visitor
  STT_FUNC. Its only masks are the 12 PC32, 13 PLT32 and 8 GOTPCREL
  four-byte fields with addend -4. Using the observed #115 bindings
  in [verify_refbin.py](verify_refbin.py), S+A-P yields all 1,064
  bytes. Placement is conditional on those bindings.
* Including ten directly referenced local helpers, five nested
  drops or iterators and four diagnostic methods, the 20 selected
  FDEs total 6,357 bytes. They agree at 5,844 raw positions and
  all 5,801 unmasked positions. For every body the two builds
  agree on code and fields. The CIE, personality, CFA, LSDA,
  call sites, types and filters agree under the repository's
  [unwind comparator](../../../tools/unwind_compare_115.py).
  The verifier also follows the object vtables and descriptors,
  checks the corresponding RELATIVE slots, the memcpy and
  _Unwind_Resume imports and all 18 PC32 entries of the
  Unexpected formatter's jump table at 0x945134.
* The seven Rust tests include three inherited L1Map tests.
  The probe exercises bin8, bin16 and bin32, every first byte
  alone and with a suffix, truncation, lengths 0, 255, 256,
  65,535 and 65,536, isolated later-field errors, layout and
  map promotion. The comparison rejects a low-bit flip at
  each visitor byte (including operand bytes by placement),
  33 changed destinations, 33 changed addends and two start shifts.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.6 and pyelftools 0.32. Only the Rust source tests execute.
Runs use fresh directories under work/. The two local builds
require exact symbols. As in the earlier reader packet, replay
across checkout roots canonicalizes generated Rust hash, anonymous
constant and LLVM IDs while preserving their alias pattern.

```sh
p=research/work-items/RE-007-risk-refbin-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/refbin-replay.log
cmp "$p/offline.log" work/refbin-replay.log
objdump -d -Mintel --start-address=0x483cdf0 --stop-address=0x483d218 artifacts/node/115/hl-node
```

The source types model layout. The 20-byte address and 12-byte
time split, tracker fields, config payload and codegen partition
are hypotheses. Successful field decoding, enclosing marker
dispatch, transitive GOT implementations, global linking, runtime
equivalence and whole-component identity remain open. Next compare
the successful second-map decoder to disambiguate its key/value
split independently of the 32-byte allocation stride.
