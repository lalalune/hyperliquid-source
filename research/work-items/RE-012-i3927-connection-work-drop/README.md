# RE-012 #3927 | Cancellation inside the connection tasks

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component node-runtime. Started on 6ae95de011a, registered on top of
e47790fa776269f0448fb2a12dfd4602b1f83222. Static comparison only.
No captured code, probe, network operation or chain action ran.

## Result

The [earlier decode](../RE-012-i3927-cancellation-pairs/README.md)
found four differing operands between two 1,206-byte cleanups. A single
[async block](connection.rs) with two upstream Arc payloads produces
both complete FDE bodies and both eight-entry switches. The frame size
is 0xf10 bytes in each build. Type names and the choice of source
expressions are inferences.

| Work FDE, end exclusive | Parent poll | Raw equal | Fixed equal | Placed equal | Switch |
| --- | --- | ---: | ---: | ---: | --- |
| 0x2aa59f0..0x2aa5ea6 | 0x2accee0 | 1,027 | 1,006 | 1,206 | 0x60344c |
| 0x2aa7750..0x2aa7c06 | 0x2ad0db0 | 1,025 | 1,006 | 1,206 | 0x60349c |

The [object records](compiler.json) precede placement. Each body has
one PC32 table reference, 24 PLT32 branches and 25 GOTPCREL fields.
The [verifier](verify.py) chooses a binding by compiler symbol and applies
S + A - P to each four-byte field. It checks GOT targets through the ELF
RELATIVE records. The switch operand is at +0x1c. The three Arc releases
at +0x3f, +0x1f6 and +0x3f7 select 0x64e7270 (0x5a8c9f0) in the first
copy and 0x64e7200 (0x5a8ec60) in the second. The remaining destinations
are shared. The [placed bodies](placed.bin) and [tables](tables.bin)
are in row order. Every table entry is a compiler PC32 reference to the
same body's text section and resolves to a local instruction boundary.

## States and callers

The tag at +0x162 has an unsigned upper bound of 7. The table below
uses function-relative destinations and frame-relative field offsets.

| State | Destination | Cancellation path |
| --- | --- | --- |
| 0 | +0x29 | Release the original captures, including the peer, policy, stream and optional permit |
| 1, 2 or above 7 | +0xd0 | Return |
| 3 | +0xd6 | Check +0x4b8 and +0x4a0 before the nested write at +0x1b8, then release the buffer at +0x178 |
| 4 | +0xaa | Drop +0x178 via 0x2abfa20 and clear +0x167 on return or unwind |
| 5 | +0x149 | Clear +0x164 before releasing the box at +0x130 |
| 6 | +0x111 | Check +0x480 for a write at +0x198, then release the shared handle at +0x168 |
| 7 | +0xc2 | Pass +0x170 to 0x2ac07c0 |

States 6 and 7 inspect +0x140 on the way to the box release. Zero
causes a second clear at +0x164. The model obtains this path by matching
an optional handle in the awaited result. A partially moved optional
string explains the separate +0x165 flag and +0x100 capacity test.

The [connection completion analysis](../RE-001-i3929-connection-completion/README.md)
places the inner frame at RBX+0x10a8. Its report drops work at +0x70
(0x2aa9d6b and 0x2aaaacb), giving RBX+0x1118. Each poll reads the
tag at +0x127a and stores the result at +0x1258. Both set +0x127f
before initializing the state-4 operation, then clear it. The
[records](records.json) retain eleven accesses per poll and seven
incoming direct sites per work FDE. The two polls have their own
connections.rs locations. Each reaches the corresponding work cleanup
twice. Attribution follows these callers and the existing runtime
[wrappers](../RE-012-node115-i3927-pair-a/README.md). This evidence
leaves both poll implementations open.

## Same-object checks and limits

| Local helper | Bytes | Fixed bytes equal |
| --- | ---: | ---: |
| Three-handle policy at 0x2ac0710 | 154 | 126 |
| Box cleanup at 0x2aad8a0 | 71 | 55 |
| Two-await operation at 0x2ac07c0 | 239 | 207 |

All three called sections agree after placement. For all five functions
the CIE, CFA instructions, personality, range, LSDA and type references
agree under the repository unwind reader. The [build](build.sh) uses
the [connection capture](../RE-001-node115-connection-captures/),
[P01](../RE-012-node115-node-runtime-p01-probes/), [allocator](../RE-012-i3911-greeting-unwind/)
and [two-await](../RE-012-i3927-two-await-drop/) sources. The last
shares its leaf types with the outer probe. The compiler emits an
out-of-line operation when both specializations are present. Retaining
its leaf destructors in the caller's object was important. An earlier
trial had a 962-byte local operation and a separate 239-byte copy with
the same name. Only the caller's own section is accepted.

The [permit](permit.rs), stream, write, state-4 operation, final guard
and other external referents are layout models or call boundaries. The
stream, optional permit and final guard objects from this build have
186, 87 and 131 bytes against 184, 80 and 137 in the node. No match
is credited for those helpers. The model addresses cancellation only.
It establishes neither scheduling nor protocol behavior, original
source types, a linked build, or any full-scope gate.

## Reproduction

Use rustc 1.95.0, Python 3.14 and Capstone 5.0.7 at the repository root.
The [control](shift.json) releases the permit unconditionally. The same
50 fields and eight case addends remain, but fixed bytes +0xb8 and
+0x354 select +0x166 in place of +0x167 in both copies. The tests
also perturb every addend and switch cell, exchange the peer bindings,
redirect a local call and corrupt unwind records.

```sh
p=research/work-items/RE-012-i3927-connection-work-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild | diff -u "$p/offline.log" -
python3 -B tools/run_tests.py --only test_node_runtime_connection_work_drop_115.py
```
