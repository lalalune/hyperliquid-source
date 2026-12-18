# RE-004 #3908 — Spot removal through event emission

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT source base b5b6fa3d40. All addresses below are ELF VAs with
exclusive ends. No new registry credit or acceptance gate requested.

## Question and evidence

Can the typed trigger and running request records used in both spot
views replace the single-Boolean value carriers in the removal model
while preserving all four compiled bodies and the real signal edges?

The [signal and views](../RE-004-node115-spot-signal-views/) build
used an opaque removal probe. The [two-store removal](../RE-004-node115-spot-trigger-removal/)
build used opaque bytes on either side of each Boolean niche. Here
one object contains the signal and four local Rust functions. The
same request, trigger, running and result types now flow from the
nested maps through removal into the actual view routines.

| Target call | Callee FDE | Object bytes | Raw equal | Relocations |
| --- | --- | ---: | ---: | ---: |
| 0x2d32b38 | 0x2d2d020..0x2d2d959 | 2361 | 2292 | 18 |
| 0x2d2d049 | 0x2d2f510..0x2d2fa7b | 1387 | 1326 | 16 |
| 0x2d32c50 | 0x2a81550..0x2a81a68 | 1304 | 1154 | 38 |
| 0x2d32c5f | 0x2a80cb0..0x2a8113f | 1167 | 1039 | 32 |

The 6219 compiler bytes agree with the existing source blobs before
placement. The checker follows all four PLT32 call references and
requires local symbols in the signal object. It reruns the original
FDE, placement, CFI, LSDA, xref and negative checks. The sole change to
the expected signal call list is the Rust symbol name for removal.
The four-byte compiler fields and target bindings remain as in the
linked packets. No alternate FDE receives credit. The source signal
remains 748 bytes against 750 at 0x2d32af0..0x2d32dde. Its register
allocation and copy order still differ. The symbol-swap control
preserves the instruction bytes and fails the signal call check.

## Account removal alias

The caller's call at 0x2d2d7f5 reaches 0x24cddc0..0x24cdeb3.
The earlier helper checker looks up relocation tables by symbol name.
In this combined build it reports a mismatch at offsets 185 and 186.
Two STT_FUNC names cover the same 243 bytes at offset zero in section
31. The call references the alias ending in f829bec52dcd0cf1. The
section name uses f62e9361ee1c5162. Selecting the unique SHT_RELA
whose sh_info equals the section index recovers one PLT32 record at
offset 185 with addend -4. The instruction at 0x24cde78 calls
0x24db830. The erase body is 241/243 raw equal and agrees after
placing that record. All 243 byte flips, a moved binding and a
truncation fail. The reached wrap_copy body has 539/566 raw equal
and no differences outside its own object relocation fields.
Neither dependency is counted again.

## Miss cleanup

At 0x2d2d616 the sole emitted error writes 212 at result +16. After
the 112-byte error copy, 0x2d32baa calls 0x2df6730..0x2df6918.
The unsigned 16-bit tag passes the signed upper split at 239 and
selects index 151 in the 61..216 jump table. The signed dword at
0x615964 relative to 0x615708 selects 0x2df68cf. This epilogue only
restores the stack and saved registers and returns. The two end
tags select different blocks. This accounts for the miss payload
without inferring any other tag semantics or the caller's separate
reason cleanup. The raw checks are in miss.log. The probe keeps an
opaque drop boundary to model other possible values.

## Failed growth and event cleanup

On growth failure, the LSDA at 0x27afe0 sends call 0x2d32d6b
(instruction 108) to 0x2d32da7 (123). The call at 0x2d32db2 (125)
uses the stack event and reaches 0x2ddd6e0..0x2dddbaa. An exception
there goes to the panic-in-cleanup block (127). The object calls
its own local drop glue for Event. The previous unconditional custom
Event destructor probe has been removed. event.rs uses compiler
cleanup of the actual Detail, with synthetic layout carriers for the
other variants. The Rust test checks all six field addresses in the
pushed element. The source body's tag store remains a qword 4.

At 0x2ddd6f1 the first qword is reduced by 2. On borrow the index
becomes 7. Above 7 the code branches to 0x2ddd95c, otherwise the
signed dword table at 0x6156d0 supplies the offset from that base.
The checker uses all eight table entries on both sides, including
the PC32 object addends minus each entry's offset. Only index 2
enters 0x2ddd7c3. The split is consistent with a 712-byte variant
whose first word has two valid choices and the other variants using
the remaining discriminants. The arithmetic checks include inputs
9, 10 and u64::MAX without assuming these all describe valid events.

| Target offsets from 0x2ddd6e0 | Object offsets | Observed operation |
| --- | --- | --- |
| 0..0x3b | same | Dispatch, index 2 for tag 4 |
| 0xe3..0x11a | same | Release key for nonzero capacity at +24, pointer +32, then test signed reason capacity at +128 |
| 0x3ab..0x3c1 | 0x377..0x38d | Tail release for positive reason capacity, pointer +136 |
| 0x43f..0x44e | 0x40f..0x41e | Return for negative or zero reason word |

Both releases use byte capacities and zero flags. The reason tail skips
the multiply by 32 at 0x2ddda87. Both operands select 0x64df4a0,
RELATIVE to 0x635de30. Among the 151 bytes in these four paired
blocks, 135 are raw equal. cleanup.py places three four-byte fields
(PC32 table at +46, GOTPCREL at +0xf4 and object +0x389, all -4).
Four internal branch displacements are checked separately, the
default split at +39, both return branches at +0x104 and +0x10a
and the jump to the shared tail at +0x116. All other bytes in
these blocks agree. Single-bit changes at all 151 offsets, three
moved references and a shortened object fail. This is a path check
with explicit block correspondence. No partial block is registered.

The full Event cleanup is 1218 bytes against 1226. offline.log retains
both bodies and the object relocations. An earlier model with identical
inner and outer buffer types produced 1299 bytes and an extra unwind
loop. Using Option::take on the outer buffer in that version introduced
extra stores and a 1343-byte body. The recursive 168-byte carrier follows
the stride at 0x2df9106 and the nested call to 0x230af10, consistent with the
[storage comparison](../RE-009-i3910-storage-snapshot-drops-wave2/).
The four-buffer and two-map alternative follows the offsets at
0x2dfdc40 and the [event extension](../RE-006-node115-event-chain-extend/).
The map types, non-owning bytes, variant names and business meanings
are unverified. Of two additional helper comparisons the 30-byte
optional vector cleanup at 0x2e022c0 agrees outside its single
GOTPCREL field. The tree cursor at 0x24432e0 differs despite equal
938-byte lengths. Neither adds registry credit. No full comparison covers all
arms, their unwind metadata, or the related 1226-byte extents
at 0x25f9520 and 0x2777790.

## Shared element cleanup at 0x23023a0

To separate a helper mismatch from the tag-4 path, the same probe
also instantiates the vector element destructor. Index 3 in the node
table enters 0x2ddd7fa. Length at +24 controls a loop over the pointer
at +16. The call at 0x2ddd813 reaches 0x23023a0..0x230244f,
then advances by 648. The compiler instead outlines a vector loop
and inlines the element logic there. A separately address-taken
drop_in_place::<Pair> in that build reproduces the complete target
element destructor. No equal call graph is implied.

At +0xc0 and +0x1e8 the node skips zero and 0x8000000000000000.
For the corresponding inner data, dword 2 at +0x38 or +0x160 skips
the release. Otherwise the signed qword at +0x60 or +0x188 must be
positive. In each case the pointer is eight bytes after capacity and
the release size is capacity times 32. The second inner release is a
tail jump. Names, possible negative inner values and why the outer
buffers precede the inner buffers in cleanup are unknown.

An Option<Vec<Row>> for both produced 185 bytes and separate sentinel
and zero tests for the inner capacities. The alternative in event.rs
models the inner owner with raw parts transferred from a Rust vector
and an explicit positive-capacity guard. Only the inner buffers of
the vector elements use this type. The inline payloads in other arms
retain the two tests. No claim is made that the original source used
raw parts. The synthetic test drops 36 paired records, exercising
absent sides, both present tags, absent and empty buffers, reserved
space without live entries, populated rows and an empty vector.

Both emitted symbols (local and global) give the same 175 bytes,
159 raw equal. The four GOTPCREL fields at +39, +80, +116 and +163
all have addend -4 and select the release slot above. All 175 flips,
four moved bindings and truncation fail per symbol. CIE bytes and
FDE bytes except the CIE pointer and PC placement agree, with no
LSDA. This is one helper, shared with other event producers. The
signal constructs tag 4 and never emits this vector. Attribution to assets
alone is unestablished and no asset window is added.

## Alternative payload cleanup at 0x2dfdc40

For a first word of 7, index 5 selects 0x2ddd942. The node adds
eight to the event address, restores its frame and tail jumps at
0x2ddd957 to 0x2dfdc40..0x2dfdd2e. The same 22 bytes precede the
object PLT32 operand at +0x256. This arm is distinct from the spot
signal. It constrains the shared Event layout, with no claim about
the producer of this particular payload.

The callee loads the initial word w. For a nonnegative signed word
the dispatch value is zero. For a negative word it is w plus
0x8000000000000001 modulo 2^64. Value two selects the block at
0x2dfdccb. Other nonzero values return. Zero releases up to four
buffers, with byte capacities at +0, +32, +64 and +88 and pointers
eight bytes later. The value-two branch uses byte capacities at +8
and +32 and passes addresses +64 and +88 to 0x24722c0. After the
first map call at 0x2dfdcf9 the second is a tail jump at 0x2dfdd0c.
If the first unwinds, the landing pad at 0x2dfdd11 calls the same
helper for the second map at 0x2dfdd1b and resumes unwinding.

Rust automatic field cleanup produced 239 bytes and put the zero
branch first. A match with a wildcard for the inactive alternatives
and manual release of just the active payload produces 238 bytes,
194 raw equal. An exhaustive match naming the two empty alternatives
separately produced 243 bytes. The source choice describes control
flow and ownership without identifying the original Rust enum.
The test checks both payload layouts with lengths 0, 1, 12 and 144,
then drops each via the containing event and covers both empty cases.

All eleven four-byte fields have addend -4. Six GOTPCREL operands
select the release slot, three PLT32 operands reach 0x24722c0, one
PLT32 reaches 0x63f0a50 and the final GOTPCREL selects 0x64df4c0.
All 238 single-bit corruptions, eleven moved destinations and a
truncation fail. The CIE and FDE agree except for the personality,
CIE pointer, function and LSDA placement fields. The 36-byte LSDA
agrees verbatim. The checker preserves both frames and both bodies.

The reached map destructor at 0x24722c0..0x247259a remains a negative
comparison. Of 730 bytes, 692 are raw equal. Besides six relocation
fields, two pairs of independent moves are reversed at +67 and +428.
The object clears eax before copying rbx to rdi. The node copies
first. This leaves 14 differing bytes outside relocations. No
instruction reordering is allowed in the comparison. The map key
type, panic data and downstream bindings remain unresolved.

## Reproduce

From the repository root with the vendored dependencies on Linux
x86-64, run

```sh
p=research/work-items/RE-004-node115-spot-removal-signal
bash "$p/check.sh" >work/removal-signal.log
python3 -B "$p/miss.py" | cmp - "$p/miss.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2dfdc40 --stop-address=0x2dfdd2e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24cddc0 --stop-address=0x24cdeb3 artifacts/node/115/hl-node
```

The script records tool versions, input and output hashes in offline.log.
It builds the locked scratch harness twice with rustc 1.95.0, ThinLTO,
256 codegen units, overflow checks and save-temps. Only synthetic Rust
tests run. No captured executable is launched.

## Results and limitations

The priority test puts the same account and maximum u64 key in both
stores across all 16 combinations of inner and outer ring/tree forms.
A first removal emits the trigger and leaves the running account
intact. A second emits the running view and empties the account. A
third miss emits nothing with an empty metadata table. The test checks
32 events including distinct inner and outer addresses, amounts, time,
limit, key, reason and execution totals. Tiny trees deliberately test
demotion and do not assert reachable insertion histories. Layout and
three base map tests also run.

The fixtures constrain the reconstruction only. The node's full state,
lookup, error and event drop behavior, exact signal code, four direct
helper mismatches in the removal packet, downstream placements and
global data and unwind equivalence remain open.
Next isolate why the vector drop is outlined and why the jump
table default block moves from +0x27c to +0x25a.
