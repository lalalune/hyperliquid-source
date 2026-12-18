# RE-001 #3929 · VaultRelationship on a sequence of bytes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses with exclusive ends. Static only.
The bounded question is which of the three visitors called from 0x4add620
owns the previously uncompared 650-byte FDE and what it decodes.

## Evidence

[comparison.json](comparison.json) contains both bodies, symbols, relocation
fields and raw differences for each row below. In a single build, the
MessagePack any_inner symbol calls the three distinct visitor symbols at
the same offsets as the node. The displacement at +1333 identifies
visit_seq over SeqDeserializer of Copied of slice Iter of u8. The visitor
at +511 reads the stream directly. The call instructions start at
0x4addb54 and 0x4add81e respectively. The map call is at 0x4add755.

| Function | Start | Bytes | Equal raw | Equal outside relocations | Fields |
|---|---|---:|---:|---:|---:|
| any_inner | 0x4add620 | 2137 | 1992 | 1981 | 39 |
| visit_map | 0x4d623a0 | 2786 | 2518 | 2502 | 71 |
| visit_seq on copied bytes | 0x4d62e90 | 650 | 562 | 558 | 23 |
| visit_seq on SeqAccess | 0x4d63120 | 556 | 508 | 508 | 12 |
| invalid_length | 0x47d2d20 | 93 | 79 | 77 | 4 |
| UntaggedUnitVisitor visit_u8 | 0x579d860 | 108 | 92 | 88 | 5 |

Only 0x4d62e90..0x4d6311a is a new registration. All masks cover four
bytes from object PC32, PLT32 or GOTPCREL records with addend -4.
The reader and the two helpers have equal CIEs and equal FDE instructions
after excluding linkage, initial PC and trailing zero padding. No LSDA.
Each of their 32 fields has a destination check, a dropped-mask control
and a one-bit test at each byte of the three functions. For the caller and
two siblings only the three call bindings above were checked. See
[offline.log](offline.log) for the two-build result.

The first and second missing elements call 0x47d2d20 with lengths 0 and 1.
An unsigned first byte of at least 3 reaches the invalid-value formatter
using the range string at 0x916169. Tags 0 and 1 pass VaultRelationship
(0x916128) and Normal (0x916181) or Child (0x916187) to 0x579d860.
Tag 2 reaches the invalid-type path for a scalar second byte. The method
at 0x649a7d8 + 24 points to 0x4d9c170 which prints
`struct variant VaultRelationship::Parent`. The corresponding method at
0x649ad18 + 24 points to 0x4d9c2d0 and prints
`adjacently tagged enum VaultRelationship`. Both strings are 40 bytes.
The path through 0x64df520 on counter overflow uses the serde_core
de/value.rs Location at 0x649cef8, line 1096 column 17.

## Interpretation and limits

[reader.rs](reader.rs) uses the struct variant supported by those two
methods. The child collection, address stand-in, field names and tag keys
use the [earlier decoder](../RE-008-alt-vault-oracle-meta/README.md) as a
layout hypothesis. The copied-byte failure path cannot prove the payload
layout. Replacing the struct variant with a newtype wrapping a struct
produces 763 bytes. One codegen unit produces 644. Renaming Child to
Other preserves all 650 unplaced bytes but fails the literal at +206.
All three controls are retained.

Placement remains open. The two built Expected methods are 21 bytes each
versus 25 on the node despite equal text literals. The custom error
constructor is 165 versus 154 and Expected Display is 19 versus 16.
The source path prefix and length differ. GOT and method pointer targets
are checked against the ELF relative relocations. Matching the destination
of a field does not establish equivalence of the entire referenced body.
Sibling exception metadata, other calls and whole-program identity remain open.

## Membership

Starting from [vaults.tsv](../RE-001-node115-l1-votes/vaults.tsv) with
`proposed=yes`, [members.py](members.py) checks extents and recomputes the
comparison split using catalogue revision
`938d549e9360ba10d4cebbb4a51ce7a258c5d941` plus this reader.
[The delta](members.log) includes the intervening 0x18c1e80 registration.
The proposed typed scope remains **200 functions**, 67 raw, 112
relocation-only, 21 uncompared. These are snapshot classifications with
the earlier placement caveats. They overlap the broader L1 allocation.

[boundary.tsv](boundary.tsv) lists direct and address-taken references,
data slots and formatter edges. Incoming sets larger than 30 are summarized.
The reader has one observed caller, nine outgoing endpoints and no observed
non-GOT data slot. Two of the 28 users of the two formatter methods are in
the typed set. Preserve the 26 generic users as vendored dependencies. A
method appearing in both paths contributes one FDE. No gate change.
Next investigate the uncompared caller 0x498ca00 of 0x4add620 and its
other map and sequence edges.

## Replay

From the repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (59807616e) and the locked offline
RE-008-alt-vault-oracle-meta dependencies. The build uses the rmp-serde
1.3.0 package, serde 1.0.229, release optimization, overflow checks,
four codegen units and rustc's local ThinLTO. Only library objects are
requested from the probe. Two independent target directories are compared.
The registration command is idempotent on the recorded entry.

```sh
p=research/work-items/RE-001-node115-l1-vault-reader
bash "$p/build.sh"
python3 "$p/reader.py" >work/l1-vault-reader/offline.log
cmp "$p/offline.log" work/l1-vault-reader/offline.log
python3 "$p/members.py" >work/l1-vault-reader/members.log
cmp "$p/members.log" work/l1-vault-reader/members.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_reader.py"
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_action_dispatch_order_batch_and_validator_vote_115.py
make verify catalogue-check reproduce
```
