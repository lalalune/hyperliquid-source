# RE-009 #3923 · Which row survives live timer expiry and who owns it on unwind?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
References d396f2bd6c and dd2f2e06a8. Static ELF virtual addresses, exclusive ends.
This follows the two live [drains](../RE-009-node115-abci-ready-drain/README.md)
through the previously opaque predicates. [timers.rs](timers.rs) adapts the
MIT [replay model](../RE-009-abci-replay-timers/timers.rs) with distinct
20-byte key types for the converted and retained maps.

## Observations

| Drain | Scan | Ring loop | Ring predicate | Tree step | Quorum query |
|---|---|---|---|---|---|
| 0x275fe30 | 0x2dcdfa0 | 0x24c1690 | 0x24a8510..0x24a8b2a | 0x239c8a0..0x239d0ab | 0x28ae260 |
| 0x2760030 | 0x2dce720 | 0x24c3a60 | 0x24a7ef0..0x24a850a | 0x239b320..0x239bb2b | 0x28ae690 |

Offsets below for call references point to displacement fields from FDE
start. Drains +0x74 select the scan. Scans +0xbb and +0x247 select
the ring loop and tree step. The ring loops use the same predicate at
+0x68 and +0xfd. All four reach the primary query on expiry, remove
the timer on either query outcome and append only on a selection.
Before primary expiry the second deadline uses 60.0 at 0x459718.
Reaching it with count below budget increments count and removes the
timer. The tree removal at +0x732 goes to 0x1d63370.

The first map of the 96-byte selection feeds the owning iterator.
An empty tree gives zero length and presence. With a root, the length
comes from the fourth word and presence is one. Both versions clear R8
and set RSI and RDI to the presence bit. The native code selects into
RSI before moving to R9, the build selects into R9 directly.
The iterator goes to [0x2357040](../RE-009-node115-abci-ready-remap/README.md).
Its Vec passes to [0x2dafd30](../RE-009-node115-abci-ready-map/README.md).

[compiled.json](compiled.json) traces the selection copies, SIMD moves,
and each byte stored after the capacity test. Indices 0..95 denote query
output and 96..127 denote builder output. Row +0 holds the key, +8
takes 96..127, +40 takes 32..63 and +72 takes 64..95. The last 32
bytes are consistent with a digest. The object also spills 32..63 at
rsp+0xf0 (tree +0x100). The target instead spills 64..95 at rsp+0x110
(tree +0x120). Neither path directly addresses those scratch slots
between row completion and return or unwind resumption. This bounded
check assumes valid disjoint Rust borrows, ABI-preserving calls and
no indirect access to unpassed stack storage. It follows normal
returns from cleanup. A second panic is outside the trace.

The two scans use growth slots 0x64e5120 and 0x64e5110 respectively.
Both resolve to 0x43bc210. The ring growth call at +0x51e unwinds
to +0x5d5, with rsp+0x10 passed to 0x24aabb0. The tree growth call
at +0x69f unwinds to +0x7c6, with rsp+0x18 passed to 0x24298f0.
Each passes the entire row. The different 248-byte destructor at the
outer drains (+0x10f and +0x197) has the same two tree destinations,
0x2478910 and 0x2448aa0, and separate exceptional map cleanup.

## Selection, initialization and exceptional exits

All four predicates read the same Once state at 0x64f01d8 after the
selection copies. Zero skips the call. A normal cold return joins that
edge at ring +0x258 or tree +0x55b. Both proceed to the registry read.
The cold paths load RCX with 0x63fe250. [compiled.json](compiled.json)
records both R_X86_64_64 fields of the 40-byte object table, the native
RELATIVE addends and the instructions that select the slot.

| Offset | Object role | Native slot | Native FDE |
|---|---|---|---|
| +24 | FnOnce vtable shim | 0x63fe268 | 0x1568980..0x15689ce |
| +32 | call_once_force closure | 0x63fe270 | 0x155fd80..0x155fdce |

0x5c87d61 saves RCX at rbp-0x50, 0x5c87e40 reloads it into RAX and
0x5c87e44 calls [rax+0x20]. This selects 0x155fd80. The earlier
[selection trace](../RE-017-node115-digest-reference-handoff/selection-once/README.md)
names 0x1568980 for +32 but checked the relocation at +24. Both object
bodies and their three destinations agree, so the text comparison alone
cannot distinguish these slots. The two once.rs Locations do differ,
219:20 for the force and 219:49 on unwrap failure. The initial 32-byte
cell agrees before relocation. Its only pointer binds an opaque initializer
in the probe and 0x1568de0 in the node.

| Path | Force call | Remap | Collect | Common landing pad | Retained, first map offsets from RSP |
|---|---|---|---|---|---|
| Ring | +0x5ca | +0x498 | +0x4af | +0x5ea | +0x190, +0x90 |
| Tree | +0x7bb | +0x60f | +0x626 | +0x7db | +0xc0, +0xa0 |

The LSDA routes all three calls to the same pad in each body.
The force sets BPL to one. Remap and collect each clear EBP. The pad
drops the retained map first and tests BPL before dropping the first
map. Only force failure still owns both. This assumes the callee-saved
register is restored during unwind and the destructors return normally.
Growth uses the separate row pad described above.

## Implementation and comparison

Two builds per profile with rustc 1.95.0 and ThinLTO. One complete
STT_FUNC compared with each complete FDE. Only recorded four-byte
PC32, PLT32 and GOTPCREL fields are excluded. The verifier checks
roles, addends, native operands and explicit placement. It binds
the time constants, Once location, selected RELATIVE slots, unwind
import and navigate.rs Locations. CFA and CIE comparisons allow
trailing zero padding and bind the personality to 0x5cad7b0 where
present. LSDA sites agree. The JSON retains both frames, original
bytes, raw differences, all bindings and residuals.

| Starts | Raw equal per body | Equal outside RELA | CGUs |
|---|---:|---:|---:|
| 0x24a8510, 0x24a7ef0 | 1431/1562 | 1423/1446 | 16 |
| 0x239c8a0, 0x239b320 | 1922/2059 | 1917/1939 | 16 |
| 0x24aabb0, 0x24298f0 | 238, 240/264 | 236/236 | 16 |
| 0x24ab9b0, 0x242aa80 | 163, 164/171 | 163/163 | 16 |
| 0x24ab420, 0x242a830 | 147, 148/155 | 147/147 | 16 |
| 0x1568980, 0x155fd80 | 66/78 | 66/66 | 16 |
| 0x1d63370 | 645/653 | 645/645 | 16 |
| 0x22fc4b0 | 224/248 | 220/220 | 2 |
| 0x22fdf30 | 164/171 | 163/163 | 2 |
| 0x2478910 | 821/845 | 821/821 | 2 |
| 0x2448aa0, 0x24444f0 | 906/938 | 906/906 | 2 |

Eighteen distinct FDEs, 12,371 bytes. Zero raw-equal, fourteen qualified
(5,129 bytes), four unmatched. The matching helpers are already
registered. No new byte credit, window registration or gate change.
The 16-unit BTreeMap::drop at 0x2478910 matches 807/821 outside
relocations. The 2-unit drop_in_place for the first tree matches
821/821 and is called by the rebuilt 248-byte row destructor. The
two profiles do not establish a common link.

## Reproduce and controls

From the checkout root on Linux x86-64 with the locked support crate
dependencies cached, Capstone 5.0.7 and pyelftools 0.33. The verifier
uses the existing replay packet's build and operand readers. All
builds are offline. No captured code or shared library is loaded.
The vendored Chrono crate warns about cfg(bench).

A second checkout changed 55 JSON lines through Rust symbol hashes,
anonymous constant prefixes and ThinLTO suffixes. Replay numbers those
IDs in order of first use, preserving equality and inequality between
uses. The log substitutes <id> for the two rlib filename hashes and
reports the digest after symbol normalization. The manifest pins the
raw JSON. The two builds in each checkout still compare before this step.
No instruction, relocation, unwind or literal field is suppressed.

~~~sh
D=research/work-items/RE-009-node115-abci-live-timers
python3 -Bu "$D/verify.py" --target artifacts/node/115/hl-node >work/replay29.log
cmp "$D/offline.log" work/replay29.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_digest_quorum_store_115 tests.test_replay_timer_delay_pointer_115 tests.test_replay_timer_tree_pointer_115
make verify catalogue-check
~~~

[Offline log](offline.log) records compiler arguments and controls.
Aliasing the two 20-byte key types leaves the timer text unchanged
but gives a 362-byte row drop. A 61-second delay likewise passes the
text comparison and fails the literal check. Inclusive budget changes
both instruction streams. Each displacement perturbation, a swapped
digest half and crossed 938-byte iterators fail their respective checks.
Swapping the Once slots, substituting a +24 dispatch, clearing each
force flag and reversing each second-drop branch also fail. The user
and digest types, 72-byte value, opaque calls and registry
prefix are layout hypotheses. Transitive dependencies including
0x1d4ce60, the initializer at 0x1568de0, full timer identity,
linked data and whole-ELF identity remain open. Next isolate how the
owning iterator's enum layout affects the two selects at ring +0x296
and tree +0x59a.
