# RE-005 #3929 · Why two peer-map decoders reach different tree builders

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Serialization. Static analysis and independent Rust compilation only.
This packet checks an unresolved edge in the exact-copy registration
for 0x2dd2980. All windows already have owners. No new coverage or gate
change is requested.

## Observations

The two responses call the peer readers at 0x2e467ea in 0x2e466b0
and 0x5aac901 in 0x5aac7c0. FDEs 0x11a6388 and 0x12fb350 cover
[0x2dd2980,0x2dd2bd7) and [0x4de6210,0x4de6467). The 599-byte readers
have equal compiled sections, but the call field at +490 reaches
different 381-byte constructors. In turn the field at +180 in each
constructor reaches a different-sized builder.

| Role inferred from Rust symbols | Lower call tree | Upper call tree |
| --- | --- | --- |
| Reader | 0x2dd2980 | 0x4de6210 |
| BTreeMap from_iter | 0x23a3800 | 0x515d170 |
| bulk_push | 0x1d0e4d0 (1,905 B) | 0x4cbd730 (1,408 B) |
| DedupSortedIter next | 0x2673500 | 0x4d58320 |
| Vec from_iter | 0x22c48d0 | 0x5ad1040 |
| VecDeque shrink_to | 0x24d6e80 | 0x580bbf0 |
| Insertion sort | 0x26ca410 | 0x53ef680 |
| Vec reserve | 0x231e050 | 0x5963a10 |
| VecDeque shrink guard | 0x2489650 | 0x57bf390 |
| bulk_steal_left | inline | 0x4c93c20 (760 B) |

At +0x470 the lower builder subtracts the right count from five,
checks the left count at +0xe6, rewrites both lengths and moves
four-byte keys and sixteen-byte values. The upper builder compares
the count against five at +0x48a, computes the deficit at +0x490
and calls 0x4c93c20 at +0x49b. The separate helper updates both
lengths at +0x47 and +0x54 and moves keys beginning at +0xb8.
Both use the same offsets for lengths and keys.

## Reconstruction and controls

peer.py uses the MIT map reader, NodeIp and PeerConnectionStatus
stand-ins, decoder and allocator shim from serialization-codec-wave5.
Both builds retain an upstream collection into a BTreeMap (tree.rs)
so the constructor can call the long sort through a slot. Omitting
that consumer yields a 380-byte constructor. The second build also
retains a split_off consumer (split.rs) in the final crate. This
suffices to reproduce the separate balancing function. The builders
have the same Rust symbol across builds. Do not infer identical
implementations from that symbol or from the shared caller bytes.
The probe does not establish that the node used split_off here.

For each root, follow the compiler's actual relocation symbol to
the next section and check the corresponding target displacement.
Two insertion-sort symbols per build reach the same target address.
Their objects are identical and have no relocations. Each address
is counted once. records.json gives FDE addresses, lengths, hashes,
symbols, target instruction bytes, destinations, unwind records and
raw differences. bodies.bin concatenates the unchanged sections
followed by the 380-byte negative. Only PC32, PLT32 and GOTPCREL
four-byte fields with addend -4 are allowed. The script checks the
zero placeholder, instruction boundary, signed destination, dynamic
slots, two named imports and 20 literal or panic-location references.

Of 9,157 bytes across 19 distinct FDEs, 8,629 match raw and all
8,593 outside 141 fields match. All 801 linked CFA bytes and 304
LSDA bytes agree. The personality pointer is checked separately.
Two captures agree. Flipping a bit at each byte, truncating a body,
changing an extent, CFA or LSDA, and swapping the two readers' or
constructors' destination lists are rejected.

## Replay

Linux x86-64, rustc 1.95.0, opt-level 3, checked overflow, v0 symbols,
ThinLTO, 16 consumer codegen units, edition 2021 except the 2024
allocator shim. Python 3.12.3 and Capstone 5.0.7. From repository root

    p=research/work-items/RE-005-node115-serialization-peer-tree
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -B "$p/peer.py" >work/peer-tree.log
    cmp work/peer-tree.log "$p/offline.log"

Initial capture used --write. No probe or captured executable runs.

## Limits

The callbacks (461 bytes versus 456), vector readers (484 versus
578) and long sorts (287 versus 272) differ in extent. Long sort slots
0x64e8678 and 0x64e52d8 resolve to 0x4f3a610 and 0x4f3ac90.
The allocation, panic, cleanup and growth routines are outside this build
comparison. The calls to 0x231dc90 and 0x5963650
receive FDE checks only. The allocator ABI model and layout-equivalent
types do not recover original source identities. No integrated link,
general semantic equivalence or whole-component identity claim.
