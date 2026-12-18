# RE-001 #3906 · Withdrawal and diagnostic L1Map insertions

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis against reference fe2c24cc17. Two complete insertion
FDEs qualify. No helper, twin or acceptance gate change.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33 and rustc 1.95.0 on Linux x86-64 run

```sh
p=research/work-items/RE-001-node115-l1map-handoff-inserts
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial capture used `python3 -Bu "$p/census.py" --write > "$p/offline.log" 2>&1`,
then `python3 -B "$p/register.py" --write` and `make catalogue`.
offline.log contains compiler arguments, source hashes, operand bytes,
test output and unwind results. Only model tests execute. No node,
visor, network or Cargo dependencies.

## Observations

The direct call at 0x44d7edd in the FDE starting at 0x44d7b10
decodes to 0x3ce0ac0. FDE 0x124ee8c spans [0x3ce0ac0, 0x3ce1074),
file offsets [0x3cdfac0, 0x3ce0074). This extends the conditional edge
in RE-001-node115-loc-edge-3ce101b and the flat-path evidence in
RE-005-node115-bridge-request-mutation/finished-withdrawal-flat to a
compiled comparison of the entire callee.

The length test at +0x31 uses 32. The small form calls 0x4557490 at
+0x19a and checks length against 64 at +0x1a9. A miss at that boundary
converts via 0x388e480. A smaller miss calls 0x4549930. Both search
paths order 20 bytes at key+8 before the unsigned word at +0. In the
tree path +0x3b2 loads memcmp through slot 0x64dfb50. The replacement
at +0x48b through +0x4a1 transfers the old and new values as 8+4 bytes.
Vacant tree insertion calls 0x37072c0 at +0x4fd. The returned entry
tag can send execution through the index check at +0x522. The failing
edge loads the 20-byte message at 0x7c624d and Location at 0x647dc88,
resolving to `base/src/l1_map/entry.rs` line 64 column 17. The vacant
result clears its first four bytes at +0x528.

The call at 0x369b011 from 0x369a480 resolves to 0x3ce2d10.
FDE 0x124f084 spans [0x3ce2d10, 0x3ce33fd), file offsets
[0x3ce1d10, 0x3ce23fd). RE-007-node115-bole-refresh-diagnostics
traces the asset word and a vector of pointer/length pairs to this site.
The callee compares against 32 at +0x35, searches at +0x201 and checks
against 64 at +0x210. The ring insert at +0x2f6 calls 0x454a7e0. The
tree insert at +0x5a8 calls 0x37059f0. Cleanup scales the capacity
by 16 at +0x19f, +0x395, +0x472, +0x61a and +0x6d3. Two Location
loads at 0x3ce333f and 0x3ce3358 resolve to the same record as the
withdrawal path.

## Inference and controls

entry.rs adapts the MIT wave4 insertion closure and the payload-inserts
model. The layout witness uses a 32-byte key with derived ordering,
a 12-byte triple with a nonzero first word and a 48-byte row. The
first word's zero niche explains absence. The nominal key and value
types and the caller's full withdrawal semantics remain unknown.

For diagnostics the model pairs the entry with the incoming value before
matching. A u64 key and a vector of borrowed string slices explain the
caller's literals, 16-byte stride, allocation cleanup and old-value
transfer. Neither the lifetime nor the element type is unique from these
bytes. Separate model tests check retention across promotion, empty
messages, high unsigned keys and replacement of a nonempty vector.

Two ThinLTO builds with 16 codegen units, inline threshold 275 and
import limit 100 reproduce identical records and unlinked text.
The direct construction from the payload-inserts packet yields 1,476
bytes for withdrawals and 1,764 for diagnostics. Both fail. Model tests exercise key offsets, tied prefixes,
unsigned extremes, a wrapped ring, replacement at capacity, promotion
on a miss and demotion at 31 versus 32. Each qualified comparison
rejects a short and extended target and a low-bit flip at each byte.

bodies.bin concatenates the two unmodified function sections. Raw
agreement is 1,407/1,460 and 1,688/1,773. All 3,089 bytes outside 14
and 22 four-byte PC32, PLT32 and GOTPCREL operands agree. census.json records source symbols, field
positions, decoded destinations, helper bindings, hashes and unwind
records. The replay checks instruction boundaries, literal and Location
contents and dynamic relocations. CFI agrees allowing relocated pointers
and trailing alignment nops. Both LSDAs (36 and 76 bytes) agree exactly.

Thirty-seven distinct supporting helper starts qualify, including ring search,
wrapped moves, tree insertion and recursive splitting. The withdrawal trace has four size gaps
(compiled/target in bytes). The dying iterator at 0x390b960
is 958/938, collection at 0x3dcc650 is 466/718, bulk push at 0x35997e0
is 2212/1491 and growth at 0x43bc3d0 is 168/100. For diagnostics 0x3daa640 is 724/989 and 0x43bbe20 is
178/100. The diagnostic iterator at 0x3905a40 has 769 non-field
differences in 938 bytes starting at +23. The replay records them in
iterator_gap. No vtable dispatch was identified in either root. Allocator, panic and unwind runtime bodies,
external libraries, caller identity, link layout and whole-node
equivalence remain open.
