# RE-004 #3913 · How are the two UserState maps released at 0x3029240?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. ELF ranges have exclusive ends. The prior
[map-pair comparison](../RE-002-node115-map-pair-string-key-drop-glue/)
left the 128-byte prefix open. The earlier [pair cleanup](../RE-004-fees-user-cleanup/)
excluded 0x3009a80 because two non-relocation bytes differed.

## Findings

0x31375b0 calls the [outer record reader](../RE-004-fees-user-outer/)
at 0x3137a59. Both call 0x3029240, at 0x3137f62 and 0x31380f8 in
the parent and 0x32a0ccf and 0x32a164d in the reader. Only the parent
calls 0x3009a80, at 0x3138265, 0x3138277 and 0x3138289. These are
indexed direct references.

The 72-byte body dispatches through seven entries at 0x6567b4 to
+32, +32, +71, +71, +71, +50 and +50. The first arm adds 40 to RDI
before calling 0x3025e80. The earlier object for 0x1882570 loads
through the pointer at this offset. The two source bodies differ at
33 and 34. Another exit jumps to the 397-byte state cleanup.
The model explains the pair as a MessagePack Result containing a
User and a 224-byte fee UserState. The model tests verify maps at
offsets 128 and 160, row sizes 32 and 56 and a 248-byte result.

The first map cleanup calls 0x3905690 at 0x30292e6 and the second
calls 0x3906900 at 0x3029396. Both represent B-tree IntoIter::dying_next.
The unwind path calls 0x30034a0 at 0x30293ba for the token map. This
155-byte helper also places in the same build. Its existing foundation
window receives no new credit. The matching code and enclosing record
support the two map types. Original Rust names are inferred.

## Comparison

| FDE interval | FDE record | Raw equal | Fields | Ownership |
|---|---|---:|---:|---|
| 0x3009a80..0x3009ac8 | 0xdb05d4 | 58/72 | 4 | rust-core |
| 0x3029240..0x30293cd | 0x11cdcb0 | 371/397 | 7 | rust-core |
| 0x30034a0..0x300353b | 0xdaf79c | 148/155 | 2 | helper only |

Two 16-unit ThinLTO builds reproduce all three STT_FUNC bodies with
S+A-P in four-byte PC32, PLT32 and GOTPCREL fields. The checker verifies
the GOT slots and RELATIVE targets, PLT unwind reference, dispatch table,
FDE, CIE and the 36-byte LSDA at 0x29a074. The four-unit control emits
the same 397-byte length but differs outside relocation fields.
Each same-shape indexed FDE at 0x3d95c80, 0x3ddd0e0, 0x3f3bf00 and
0x46ec970 changes one direct destination. All are excluded.

## Reproduction

From the repository root with the trading encoder lockfile cached, run

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-iter
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

drop.rs reuses the typed layout of the earlier cleanup and takes the
addresses of the two iterator next methods and two error destructors.
This compiler context keeps iterator operations available independently.
build.log records compiler, symbols and tests. census.py --write emits
census.json and bodies.bin. The default replay checks the frozen files.
offline.log records 4,992 single-bit corruptions, 13 shifted fields, six
shifted extents, seven table entries, four unwind and two GOT mutations.

The common build does not reproduce all descendants. 0x3905690 has
the same length with instruction differences. 0x3906900 measures
958 vs 938 and 0x3025e80 measures 173 vs 209 bytes. Their existing
registrations use other contexts. Full transitive identity remains open.
