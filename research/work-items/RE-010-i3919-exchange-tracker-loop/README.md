# RE-010 #3919 | How does the exchange consume a batch of tracker votes?

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 928338888f. Static only. ELF virtual addresses with exclusive ends.

## Observations

The exchange consumer at 0x2beecd0..0x2bef496 has two paths adjacent
to the [validator vote collector](../RE-010-i3919-exchange-validator-outcomes/).
The calls at 0x2beeea8 and 0x2beeec8 take exchange+0x3d98 and +0x3e50,
respectively, in RDI. Both pass the exchange base in RSI, base+0x3f08
in RDX and RSP+8 in RCX. This agrees with the tracker bases in the
[digest vote study](../RE-010-node115-digest-tracker/). Scanning .text
for E8 and E9 destinations finds only these two direct call candidates
to the two consumers. Indirect references remain possible.

| Consumer | Selector call | Height call | Cutoff helper |
| --- | --- | --- | --- |
| 0x2760230..0x2760377 | 0x2760252 to 0x28ab0a0 | 0x2760304 to 0x27605d0 | 0x28ac490 |
| 0x2760380..0x27604c7 | 0x27603a2 to 0x28aa370 | 0x2760454 to 0x27604d0 | 0x28aced0 |

The first call returns a three-word vector descriptor. Count zero
goes directly to cleanup. The byte range is count times 104. Each
iteration tests the word at row+8 against 0x8000000000000001.
Equality exits without invoking the height helper. For a live row the
consumer transfers 96 bytes to the stack, passes the first word as
height and uses the saved fourth and second arguments as arguments
three and four. The local row is destroyed after the height call.
The early exit is a compiler niche check in the probe. It does not
establish a sentinel protocol for valid input data.

At 0x276034d the exceptional path from the height call records the
advanced iterator pointer and destroys the local vote. At 0x2760343
failure of local destruction bypasses this second attempt. Both reach
0x276035f to destroy the remaining iterator. The normal exit at
0x2760322 uses the same 0x277e270. Its two row drop sites use exactly
the 0x277d220 definition also called from the consumer. The latter
uses 104- and 96-byte allocation strides and two distinct tree cursors.
Its second map cleanup at 0x2777290 calls the second cursor again.

## Key collection inside the selector

In 0x28ab0a0..0x28abdc3 the call at 0x28ab4f5 reaches
0x22bbe80..0x22bc31b. The result goes to 0x36c7f70 at 0x28ab508.
The call at 0x28ab513 destroys that collection and the false branch
at 0x28ab51b skips the second collector call at 0x28ab611.
Compare the [support gate](../RE-017-node115-digest-support-gate/).

keys.rs models the input as a 72-byte iterator over deque or tree entries.
The small path swaps exhausted slices and advances by 104. The large
path calls 0x2390200. The collector projects 32-byte keys, reserves
from the remaining size hint after taking the first element and builds
a BTreeSet. The reserve call at 0x22bc195 takes alignment 1 and size
32. The sort paths use 0x26d28e0 and slot 0x64e4e18 to 0x36e3320.
The bulk tree build calls 0x1cec4a0. Delegating size_hint, outlining
the tree step and projecting references before copied() give the
target code with six codegen units and sort consumers in the base
crate. An earlier single-crate build with direct value projection
emitted 1,178 bytes and different stack slots.

Only 0x22bbe80 matches this object across the equal-length FDEs.
There are 13 four-byte PLT32 or GOTPCREL fields. The 20-byte key
collector fails at 1,180 versus 1,177 bytes at 0x22bb880, including
a different branch on allocation failure. Its unplaced bytes and fields
are retained. The same-build tree iterator step is 521 versus 553
bytes. The bulk push helper is 2,215 versus 1,755. Reserve and
insertion sort have the target lengths 142 and 257, which alone
establishes no byte match. No helper credit.

## Interpretation and comparison

The MIT Rust probe models a batch as Vec<(u64, Vote)> with a pair of
deque-or-tree maps and 32 remaining bytes. Keys of size 32 and 20
and values of size 72 reproduce both map layouts. The nominal fields
and pointer types are inferences. The short borrows of the exchange
prefix, history and context model only the observed interface.
An underscore-prefixed binding keeps the vote alive until after the
height update. The model does not read or validate any signature.

The watermark harness is adapted from
[the prior ABCI packet](../RE-009-node115-storage-abci-logic-byte-matches/verify.py).
It keeps both helper addresses and makes the first helper result opaque.
Without these constraints the three-unit build emits a 224-byte
watermark with the allocation cleanup removed. The two target Location
objects at 0x643b2c0 and 0x643b2d8 point to
l1/src/abci/hash_signature_tracker.rs at 174:42 and 184:22. The new
consumer follows the ABCI ownership of the two height functions.

| ELF VA | Role | Raw equal | Equal outside fields | Placed |
| --- | --- | ---: | ---: | ---: |
| 0x2760230 | Batch consumer | 302 | 295 | 327 |
| 0x22bbe80 | Selector key collector | 1131 | 1127 | 1179 |
| 0x2760380 | Twin control | 303 | 295 | 327 |
| 0x27605d0 and 0x27604d0 | Watermark, each | 211 | 209 | 253 |
| 0x277d220 | Vote drop | 334 | 334 | 362 |
| 0x277e270 | Remaining iterator | 164 | 164 | 188 |
| 0x24444f0 and 0x2448aa0 | Tree cursors, each | 906 | 906 | 938 |
| 0x2777290 | Second map cleanup | 163 | 163 | 171 |

Two new relocation-qualified bodies, 327 ABCI and 1,179 rust-alloc
bytes allocated to ABCI. No first-party
exchange or whole-body raw credit. The search across all equal-length
FDEs finds exactly two tracker consumers. The twin, two watermark instances
and all five cleanup functions are uncounted controls. The checker
follows the actual symbol edges in the three-unit build. The eight
consumer fields are seven PLT32 and one GOTPCREL. The controls add
PC32 fields including two addends of +20 for the LazyLock state.
All fields are four bytes. The checker verifies the expected symbol
role, offset, kind and addend before comparing every placed byte.
It rejects single-bit corruption at each byte, wrong symbols, changed
addends, truncation and extension. The target CIEs and exception data
match after pointer placement. The 0x24444f0 FDE differs in the length
word and four trailing zero bytes, 84 versus 80. All other FDEs agree.

## Reproduce

From the repository root with Linux x86-64 rustc 1.95.0 (59807616e),
Python 3.12.3 and pyelftools 0.33. The build uses locked offline
allocator dependencies, checked overflow, opt-level 3 and ThinLTO.
The tracker build has three codegen units. The key build reuses the
[map collector workspace](../RE-010-i3919-exchange-l1map-try-collect-outlined/probe/)
and its allocator interface with six units.

```sh
D=research/work-items/RE-010-i3919-exchange-tracker-loop
(cd "$D" && sha256sum -c MANIFEST.sha256)
t=$(mktemp -d work/tracker.XXXXXXXX)
bash "$D/build.sh" "$t/first"
bash "$D/build.sh" "$t/second"
bash "$D/keys.sh" "$t/first"
bash "$D/keys.sh" "$t/second"
python3 -B "$D/census.py" "$t/first" "$t/second" >"$t/replay"
cmp "$D/offline.log" "$t/replay"
objdump -d -Mintel --start-address=0x22bbe80 --stop-address=0x22bc31b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2beee92 --stop-address=0x2beeecd artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2760230 --stop-address=0x27606cd artifacts/node/115/hl-node
```

## Limits

The selector is an external boundary. Its six-byte Rust adapter
forwards to unresolved next_batch and is excluded. The linker permits
unresolved symbols only to retain the comparison objects. No executable
is run. Neither selector implementation, the two watermark helper
implementations, initialization, static data, Location or vtable
contents are claimed from the probe. Target call bindings are qualified
placements, not an independent link. The caller above the batch loop
and the integrated ELF remain open. Next compare the selection traversal
at 0x28ab0a0 against the other path at 0x28aa370. No gate change.
