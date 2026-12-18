# RE-009 #3923 · What does the block worker collect at 0x236eaa0?

ABCI, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 669267a1a02baa116c3a37032a81c2fa3d4839db. This closes the
collector comparison left open by the [iterator cleanup](../RE-009-node115-abci-outcome-iterator/README.md).

## Observations

The call at 0x2d242de in 0x2d23610 passes the output at rsp+0x2c0 and
input at rsp+0x2d8. Stores at 0x2d242b2 and 0x2d242c6 set input+72 to
zero and input+80 to the address rsp+0x240. This captures the address
of a pointer slot. At 0x2d23641..0x2d23645 the worker fills that slot
from [entry RDX+24], then reads the pointee at +56 and later +8. The
only other explicit use of rsp+0x240 before this call is the address
passed into the iterator. The collector copies the pointer at 0x236ee66
to its stack at +96. FDE 0x10fdbdc covers
[0x236eaa0,0x236f453), the only indexed extent of this length.

The first tree pull uses 0x244c950. At 0x236ec2e the key comes from
node+8+8*i, the value from node+96+56*i. The 64-byte ring row and
tree paths converge on a checked increment at 0x236ecad. The first
56-byte output write starts in the block at 0x236ee29. The loop checks
the copied counter at 0x236f035. Both overflow branches load 0x642ccb8,
whose complete rustc path and line 82 column 9 in enumerate.rs agree
with the compiler Location. The reserve call at 0x236f0fe passes 8 and
56 for alignment and size. The unwind at 0x236f2f4 drops the remaining
input before the partial output. The LSDA contains 20 call-site rows.

## Rust model and comparison

The inferred operation consumes either a ring or a tree, enumerates in
iterator order and moves each bundle into a new vector, discarding the key
and ordinal. [collect.rs](collect.rs) supplies a real captured reference and
a separate generic collect boundary. The adapter layout explains the extra
pointer without assuming its referent. The verifier joins the repository's
MIT map-conversion types, L1Map, owning Rows and history-height allocator,
inlining the Item drop shim around the external non-unwinding release.
The probe retains reserve users with zero-sized, byte, large and over-aligned
elements. Without those users the local reserve and grow specializations
were 117 and 206 bytes versus 142 and 233 in the node.

Two independent three-unit ThinLTO object builds agree. The collector
matches 2302/2483 raw and 2283/2283 outside 50 four-byte ELF RELA fields
(PC32, PLT32 or GOTPCREL, addend -4). For each field the verifier checks
a decoded external operand, the exact referenced helper symbol, GOT
relative binding, PLT import or Location data as applicable, then checks
all bytes after placement. CIE, CFA instructions excluding trailing NOPs
and the 125-byte LSDA match. Personality identity at 0x5cad7b0 remains open.

The same objects reproduce dying_next 0x244c950, deque drop 0x24feb30,
vector drop 0x2303a90, pair drop 0x2302b90, value drop 0x2300ff0,
mapped iterator drop 0x2308440, reserve 0x231e050 and grow 0x231dc90.
Together the nine bodies have 84 checked fields and 4771 placed bytes.
Only the new alloc specialization is registered. All eight helpers already
have windows. Item release 0x230f410 remains an opaque call boundary in
this build. The allocator and panic implementations, caller body, exact
application types, any vtable ownership and whole-ELF identity remain open.

## Reproduce

From the repository root with the authenticated ELF, Python, Capstone and
rustc 1.95.0 installed, run

```sh
d=research/work-items/RE-009-node115-abci-outcome-collector
mkdir -p work
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x236eaa0 --stop-address=0x236f453 artifacts/node/115/hl-node
bash "$d/run.sh" >work/outcome-collector.log
diff -u "$d/offline.log" work/outcome-collector.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The unlinked comparison uses only rustc and the standard library. Compiler
versions and flags are in [offline.log](offline.log). [census.json](census.json)
indexes the raw unplaced [objects' function bodies](bodies.bin), controls,
input hashes, destinations and unwind records. Replay permits consistent
renaming of compiler symbol hashes only. Initial generation used run.sh
with --write, then bash "$d/register.sh" on the unregistered checkout and
make catalogue. Only locally compiled test executables run.

Removing the capture gives 2467 bytes, leaving drop inlining to rustc gives
2451, and shrinking Item to 56 bytes leaves 2483 but only 2154/2283 equal
outside RELA. Opcode corruption, changed destinations, a shortened extent
and a missing cleanup table fail their respective checks. Debug and optimized
Rust tests cover empty, singleton, wrapped ring, sorted tree and lengths
around 32 and 64, checking order and exactly-once release. These are model
controls. No gate change. Next, which caller supplies the object at
[entry RDX+24] and what do its +8 and +56 fields represent?
