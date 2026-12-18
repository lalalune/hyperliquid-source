# RE-009 #3923 · Rayon join on filtered borrowed rows

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 9f757598e451611aa7126ef988a698cb2985461c. One
rayon-core dependency specialization allocated to abci through bridge
0x5b399f0 in the [inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv).
First-party attribution is open. No gate change.

## Evidence

Which compiled join schedules the second arm of the borrowed-entry
bridge? In ELF virtual addresses the complete FDE is
[0x54494d0, 0x544998b). The [census](census.json) stores the raw
instructions at the following edges, their destinations and lengths
of the caller FDEs.

| Caller | Call site | Destination |
|---|---|---|
| 0x5669a00 | 0x5669a93 | 0x54494d0 |
| 0x566b9c0 | 0x566ba4f | 0x54494d0 |
| 0x54494d0 | 0x5449690 | 0x5b399f0 |
| 0x54494d0 | 0x5449851 | 0x5445d10 |
| 0x5445d10 | 0x5445d5a | 0x5b399f0 |

At +0x102 the join takes the address of 0x5669c40. It writes that
pointer and a stack address to a 16-byte deque slot. A direct call
at +0x1c0 enters the bridge. The path at +0x381 runs the other job
inline. Both reach the same bridge. That bridge calls 0x4d53a50,
also used by the [key iterators](../RE-009-abci-row-lists/README.md).
It steps by 152 bytes and copies 20 bytes from +128 into a temporary.
Signed overflow on negating the first result word skips emission.
Other results are stored with a stride of 136. These observations
motivate the Entry, Option and Row shapes in [join.rs](join.rs).
The state callback is a stand-in. The join alone cannot identify its
application types or the meaning of the other entry fields.

The reverse edge goes through 0x59ede00 to the distinct 1222-byte
join at 0x59dd2e0. That function calls back to 0x5b399f0 at
0x59dd49d. The same Rust build emits both closures under the same
symbol stem. The longer peer qualifies separately with 1128 raw
bytes equal and already has a window. Only the short closure is new.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12,
repository analysis dependencies, GNU readelf, rustc 1.95.0 and the
locked offline dependencies used by the row lists packet. Rayon
1.10.0, rayon-core 1.12.1 and crossbeam-deque 0.8.8. The reused
[build function](../RE-009-abci-row-lists/verify.py) uses edition
2024, staticlib, opt-level 3, overflow checks, PIE, ThinLTO, four
codegen units and saved objects. No captured execution.

```sh
d=research/work-items/RE-009-abci-row-join
rustfmt +1.95.0 --edition 2024 --check "$d/join.rs"
python3 -Bu "$d/verify.py" >work/row-join.log
cmp work/row-join.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5b399f0 --stop-address=0x5b39ee5 artifacts/node/115/hl-node
```

Registration on a base without the window uses `bash "$d/register.sh"`
and `make catalogue`.

## Implementation and comparison

Two builds reproduce [the unplaced STT_FUNC](bodies.bin) and
[census](census.json). Only 0x54494d0 qualifies among equal-length
FDEs. Zero raw-equal bodies. 1105/1211 bytes agree raw and 1099/1099
agree outside 28 four-byte object relocations. PC32, PLT32 and
GOTPCREL use addend -4. The two TPOFF32 fields at +0x45f and
+0x467 use -1120 plus 0 and 8. Both panic count instructions and
their displacements are checked. CFI and LSDA match after mapping
rust_eh_personality to 0x5cad7b0.

The [offline controls](offline.log) fuse map and filter_map, producing
1160 and 1187 bytes. One bit flipped at each position leaves 104
mutants eligible under the mask. Replacing the bridge, job pointer
or inline runner also survives masking. All fail against the body
placed with the recorded destinations. This placement replay checks
consistency with the target, without establishing linker identity.

## Remaining gaps

The panic text and two Rayon Locations agree by bytes or by crate
path and coordinates. The two deque Locations differ. At +0x40d
the source gives 87:30 and the target 64:33. At +0x42b they give
427:29 and 407:29. Deque pop, inline runner and stack job drop
qualify separately. Resize, steal, job execute, list drop and the
bridge itself differ in this build. GOT destinations are recorded,
with implementation identity, panic payload vtable, full TLS layout
and whole ELF open. Next reproduce the 1269-byte bridge. This
build emitted only 727 bytes there.
