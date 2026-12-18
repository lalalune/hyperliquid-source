# RE-002 #3929 · Value readers at 0x1506ba0 and 0x4dab700

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04 ELF integration, foundation. All addresses are virtual.
Reference 30be77056b, [artifact model](../RE-008-alt-state-type-decoders/harness/artifacts/)
and [earlier caller comparison](../RE-002-node115-harness-rematch-05/census.json)
record 6. Can the same compiler object explain the diagnostic table
through both incoming LEAs, including the string cleanup?

## Evidence

Yes. The 224-byte L1Map deserializer at 0x1506ba0 has six PC32
switch entries at 0x4656ec into its own instruction boundaries.
The string arm 0x1506c19 calls the 137-byte visit_string at
0x14fd500. The table references at reader +192 and visitor +41
identify **the same compiler section 117** in codegen unit 02.
Both invalid_type calls use GOT 0x64e0900 to 0x5c54bd0. The array
and map arms call 0x1577a20 and 0x1579320. All three helper bodies
match outside compiler fields.

The 32-byte object has no drop pointer, size zero and alignment one.
All file bytes agree, including the zero word at +24. The only
R_X86_64_64 source slot with addend zero names the Expected formatter
in section 78. Target 0x63fbd38 carries an R_X86_64_RELATIVE to
0x15009e0. Its 25 bytes match except for PC32 +14 to 0x46601c,
the same 29 bytes the compiler emits for the map expectation. The
addresses are observed, the link layout is not predicted.

All six FDEs were already registered. The [raw comparison](offline.log)
gives VA, exclusive end, FDE, unwind comparison, source/target hashes,
equal count, mask count and offsets. Of 1,116 code bytes, 947 agree
raw and 928 of 928 agree outside 47 four-byte compiler PC32, PLT32
or GOTPCREL fields. All six unwind records agree. A changed opcode,
truncated body, truncated table, missing slot, shifted addend, flipped
alignment and shifted literal fail. The visit_string cleanup calls
0x635de30 via 0x64df4a0 twice and resumes via PLT 0x63f0a50.
External binding and recursive helper closure are outside this check.

## Inline control and final table


The second reader [0x4dab700, 0x4dab847) uses two internal error
paths. A direct SmallMap probe gave 315 bytes, hoisting the numeric
payload load. The unmodified artifact model gave the separate
224-byte reader and 137-byte visitor above. In a scratch copy of
serde_core 1.0.229, changing the existing inline hint on
Visitor::visit_string at de/mod.rs line 1565 to inline(always)
produces exactly the 327-byte extent. This is an experimental
inlining choice. The original source annotation is unknown. Each
build fails against the other reader. Both inline runs reproduce
289 raw bytes and all 287 bytes outside ten four-byte compiler
operands. The 16-unit FDE and LSDA match under unwind_compare_115.

The jump table at 0x91539c dispatches strings to 0x4dab73f.
The inlined string rejection uses the table at 0x64b1e10
via PC32 +93. The other path uses the same table at +265.
The two invalid_type GOT calls still match. The sdallocx slot
at +135 and +315 is used on normal and unwinding cleanup.
The only table relocation at 0x64b1e28 selects 0x5941c70,
which loads the identical map text at 0x9385cf. This method
was already seen through other tables. The array helper at
0x4e25300 has 204 bytes to the probe's 202 and the map helper
at 0x4e284c0 has 436 to 434. Their roles follow from the switch
and compiler references. These are the 16-unit results.

## Six-unit build

With six codegen units the inlined reader retains exactly its code
and all ten reference roles. The unwind comparison reports padding
for 0x4dab700. The two child bodies now match, including unwind
records. In the cleanup the compiler uses RBX for the unwinding
exception and computes the local address from RSP instead of
reusing a live RBX pointer. This is a build sensitivity observation.
It does not identify the node build flags.

| FDE | Extent | Equal raw | Fields | Equal outside fields |
| --- | ---: | ---: | ---: | ---: |
| 0x4dab700 | 327 | 289 | 10 | 287 |
| 0x4e284c0 | 436 | 362 | 21 | 352 |
| 0x4e25300 | 204 | 170 | 10 | 164 |
| Total | 967 | 821 | 41 | 803 |

The two children share the Expected table at 0x649d5d0 with its
23-byte method 0x5c4f180. The separate slices 0x649d5c0 and
0x649d5f0 point to the array and map length messages. Two more
records at 0x64c2608 and 0x64c25d8 match hashbrown 0.15.2 raw/mod.rs
lines 2489 and 169 after remapping the vendor path. The five
objects agree on all 112 bytes and five RELATIVE slots. These are
supporting comparisons, outside the 353-table denominator.

The log follows every child field. The visit_seq target 0x59be8f0
matches, as do the invalid_length helper and L1Map drop. Further
helper internals are outside scope. The array iterator drop at
0x59d1c50 has an unwind padding difference. The map's visit_map
at 0x59853c0 (858 compiled vs 863 target) and drop of Value at
0x4e50b60 (537 vs 273, three uses) differ in this build.

The [MessagePack study](../RE-002-i3929-elf-map-visitors/) and these
two distinct 32-byte objects account for 353 of 353 historical map
diagnostic tables (11,296 bytes including 353 eight-byte slots).
This is one family, not a whole-section denominator. Only the
three six-unit FDEs above are new. [body.bin](body.bin) contains their unplaced
compiler sections, with [records.json](records.json) listing fields
and destinations. The wrapper symbol names L1Map::deserialize but
its human-readable branch forwards to serde_json::Value dispatch
with default Serde visitor code. Allocate conservatively to
foundation as vendored-crates with no first-party or gate credit.
The map type follows the RE-008 model, without proof of exact
generic arguments. Next isolate the differences in
visit_map and the shared Value drop.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e).
The script compiles the locked RE-008 artifact probe in three
configurations (original 16, inline 16, inline 6) with release O3, overflow checks and ThinLTO, keeping the post-LTO
objects. No linking, probe or node execution. Both clean builds gave
identical output.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-value-map
for d in value-a value-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" --check >"work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
