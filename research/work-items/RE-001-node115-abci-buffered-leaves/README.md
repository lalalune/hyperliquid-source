# RE-001 #3929 · ABCI buffered hash leaves at 0x141b1e0, 0x4305850 and 0x43087c0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Caller baseline
`98827506961288d8db81c904c03a5038cb9adc07` and the
[leaf visitors](../RE-001-node115-abci-leaf-visitors/README.md).
No captured execution or gate change.

## Evidence

Following the seven string visitors to their shared writer at 0x141a8c0
identifies two references to 0x44a79d. The bytes there encode the format
`hash error: {}\n`. All 135,313 complete .text FDEs in the
[eight-component scan](../RE-001-node115-eight-way-closure/README.md)
yield **22 distinct FDEs** with RIP-relative LEAs of this exact literal.
All 22 have a path from registered ABCI code in one or two steps.
[The census](census.json) records the starting FDE, instruction VA,
edge kind, operand VA and destination FDE for each step. A branch_slot
uses a RELATIVE relocation. A lea selects a possible descriptor with
plausible size and alignment, relocated method at +24 and constructor
at +32. This shows potential dispatch, without proving dynamic use.

The 21 compared literal users and one additional selector have 877 incoming sites in this model, including
668 descriptor loads, 197 indirect branches via relocated slots and twelve
direct calls. At 0x3c51aea a reference to 0x6476f30 selects 0x150d550,
which jumps via 0x64df5f8 to the date visitor 0x141bdb0. At 0x141b627
the call from 0x141b610 enters 0x141a8c0. The writer stores an eight-byte
little-endian length before writing the payload. Both writes require
strictly more free capacity than the requested length for the fast path.
A reported error on the first write still leads to the second write
after error disposal on the normal return path.

0x64df4a8 points to 0x141adb0. The slow path loads slot 0x64df510 at
0x141adf1 and calls through r14 at 0x141ae1d with the inner writer at +32.
The slot resolves to [BLAKE3 update](../RE-002-node115-blake3-update-link/README.md)
at 0x160b3a0. These edges support a buffered hasher. The generic slow
writer is outside the ABCI count. The matched scalar and array visitors
test for the minimum i64 tag, returning zero for other tags and four
after a leaf write. The date emits the signed day count from the common
era. Integer signedness, field names and concrete source types cannot be
read off equal byte sequences. The Rust Node models the accessed prefix
with a valid stream reference and does not define the other variants.

At 0x4305850 the state word at +0x300 is compared with 2. A different
value triggers a call to 0x43ccd70 with the state address and record.
Both paths visit 32 bytes from +0x309. At 0x43087c0 the input is instead
resolved by 0x3ef3bd0. Table 0x7bec2c gives five in-range branches to
select +0xe8, +0xf8, +0x108, +0x128 and +0x118 in that order. The next
entry falls outside this FDE. Each arm tests the word just past 32 bytes.
These observations suggest lazy initialization. The reconstruction of 0x4305850 leaves 0x43ccd70 opaque.
The state ordering and ownership of the inner fields remain inferred.

### Packed time and cache selection

The four incoming branches via 0x64df5a0 include the 0x3d5e950 veneer
from [the packed capture](../RE-009-node115-root-packed12-captures/README.md).
At 0x141b1f1 a single 64-bit load supplies the packed day and seconds.
The low word uses a signed year at bit 13 and a nine-bit ordinal at bit
4. The high word is shifted logically. The fraction comes from +8 at 0x141b234. The 400-year correction, 146097 days
per cycle, epoch subtraction of 719163 and multiplication by 86400 give
a signed seconds write followed by the original four fraction bytes.
PackedTime models the twelve accessed bytes. It neither validates calendar
inputs nor converts the fraction. A borrowed DateTime implementation
gave 461 bytes. The packed arithmetic gives the full 451 bytes.

The LEA at 0x3d3bce1 selects 0x6479900. Its visitor 0x43087c0 calls
0x3ef3bd0 at 0x43087c8. The other direct sites are 0x4210f44,
0x42112cc, 0x42112dc and 0x434daf3. The selector serves this visitor and three other caller FDEs. The five signed table entries were checked against object PC32
addends less each entry offset. The table is outside the code comparison.

| Tag | Cache offset | Initializer | Vtable | Shim / method | Payload offset | Compute destination |
|---|---|---|---|---|---|---|
| 0 | 0xe8 | 0x43504c1 | 0x6487610 | 0x4354310 / 0x434fd80 | 0x90 | 0x14326a0 via 0x64df970 |
| 1 | 0xf8 | 0x43503e6 | 0x64874d0 | 0x4354480 / 0x434fc70 | 0xa0 | 0x432a100 |
| 2 | 0x108 | 0x435042f | 0x64874f8 | 0x4354420 / 0x434fdd0 | 0xb0 | 0x4329d90 |
| 3 | 0x128 | 0x4350553 | 0x6487638 | 0x4354220 / 0x434fd20 | 0xd0 | 0x43296b0 |
| 4 | 0x118 | 0x435050a | 0x6487660 | 0x43543c0 / 0x4350270 | 0xc0 | 0x4329a20 |

Each 73-byte OnceLock initializer calls via 0x64df9f0 to 0x5c87d50.
Each vtable has null drop, size and alignment eight, and two methods.
Both methods pass the same tag and second pointer relative to the payload
at +16. The assumed 72-byte suffix only expresses that pointer difference.
The tag-zero pair is 80 bytes each, the other four pairs 82 each. A
single slice argument gave 75 bytes. Private calls with only constant
tag users gave 77, and exported calls gave 83 for tags 1 through 4.
The compile-only uncached function keeps the tag in the call ABI while
allowing direct local calls. The five compute functions are opaque ABI
stand-ins. No output or equivalence claim covers them or uncached.
The script checks the two once.rs Locations at 0x64874b8 and 0x64876d8,
the dispatch slots, both vtable roles, the individual fixed bytes and
unwind records for all 15 standard library instances. Their raw bodies
and bindings are under initializers in census.json. They add no ABCI
members or registry rows. Separate callback targets prohibit transferring
a match solely on the shared shape.

### Ownership and controls

The three ABCI candidates are the packed time visitor, cached record visitor
and variant visitor. The recorded descriptor sites selecting 0x4305850
are 0x2a1ac7e, 0x451421c and 0x566ff4e. Two lie in storage candidates.
We allocate the writer once to ABCI because of its hash leaf ABI, the
same format object and its ABCI descriptor consumer at 0x451421c.
Usage by storage remains visible. This is a research allocation.

The cached record's initializer at 0x43ccd70 selects 0x6487df8 and
calls via 0x64e2260. Its two method slots at +24 and +32 point to
0x4354360 and 0x43ccdc0. Both call 0x1426dc0 through 0x64df880.
The cache_paths section of census.json gives method extents and exact
instruction, Location, file, line and column evidence for the underlying
functions. All six computations use the keccak-asm Location at 0x63f6008.
For selector tags 1 through 4 there are also three ordered references
to alloy-consensus transaction/rlp.rs lines 42 and 62 around alloy-rlp
header.rs line 170. The tag-zero callback lacks those three references.
This supports a shared transaction hashing dependency. The selector
0x3ef3bd0 stays outside the registry delta despite a complete compiled
comparison. A panic Location in an inlined dependency cannot establish
exclusive ownership of the caller.

## Implementation and comparison

[Independent Rust](leaves.rs) uses the existing locked BLAKE3 1.7.0 and
Chrono 0.4.38 packages. The original versions remain unknown.
Two fresh builds must yield identical relocatable objects. Thirteen symbols
(2,975 bytes) cover 22 distinct intervals (4,583 bytes), all relocation
qualified, none fully raw equal. 3,853 bytes agree before masking and
all 3,819 fixed bytes agree. Only four-byte object fields with addend
-4 are masked, 93 GOTPCREL, 74 PLT32 and 24 PC32. No placements.
All 191 destinations must separately agree with their symbol role.
Copies must agree on every slot, direct call, literal and field offset.
The script checks the compiled format bytes, relative addends, memcpy
GLOB_DAT and _Unwind_Resume PLT jump slot. It rejects a truncated body,
a changed first byte and each one-bit displacement mutation separately.
The latter survive a mask-only comparison. LSDA bytes match in all 21 users. The selector has no LSDA.
CIE and FDE comparisons omit only CIE personality bytes 19..22 and
FDE CIE pointer, initial PC and LSDA pointer at 4..11 and 17..20
(inclusive). The selector and 18 literal users match on this basis.
The three word visitors retain an FDE mismatch. The source record is four
bytes longer with four extra trailing DW_CFA_nop bytes and a different
length field. The replay requires exactly these differences. For the
selector and 15 standard library bodies the entire CIE and all FDE bytes
outside 4..11 agree. These checks do not establish linked unwind identity.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc/cargo 1.95.0. Use ordinary Python with assertions.
Fetch only the locked dependencies if missing. The script builds each
dependency offline in release mode with overflow checks and three jobs,
then compiles the library with edition 2021, opt-level 3, overflow checks
and --emit=obj. No candidate program runs.

```sh
d=research/work-items/RE-001-node115-abci-buffered-leaves
mkdir -p work
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.toml
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-iso-calendar-date/reference/Cargo.toml
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B "$d/census.py" > work/buffered.log
diff -u "$d/offline.log" work/buffered.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --write for regeneration, then --register to apply register_census_delta
and shard_byte_windows to the fp-abci delta before make catalogue.

## Remaining gaps

Registration adds 0x4305850 (261 bytes, nine fields). At acc886c22f
the existing [timestamp suffix](../RE-009-node115-abci-low-root-timestamp/README.md)
occupies 0x141b1ff..0x141b3a3. Keep that row and use the complete
0x141b1e0 FDE comparison only in the candidate inventory.
At a6aa903a14 the [root hash visitor](../RE-009-node115-abci-root-hash-visitor/README.md)
already owns 0x43087c0 in abci-p03. Its independent comparison here
adds no second window. The three candidates cover 914 bytes with
783 raw equal, all 782 fixed bytes equal and 33 checked relocations.
All three fixed unwind programs and LSDA bytes agree. At the
[eight-way snapshot](../RE-001-node115-eight-way-closure/README.md),
the other 19 literal users were already ABCI members. This includes
the [pair](../RE-009-node115-abci-low-root-pair/README.md) at 0x141b8a0,
where this packet retains a failed 268-byte candidate against 252.
The failed borrowed time candidate is retained too. The union adds
three distinct intervals to 2,046 for a proposed 2,049 ABCI candidates,
2,029 with qualifying catalogue or new comparisons and 20 open. No
total_function_windows or acceptance decision follows. Next test the
transaction encoding helper at 0x432a470 and account for its data.
The computed hashes, remaining indirect consumers, source type names
and final linkage remain open.
